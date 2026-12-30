// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.os.Build;
import android.util.Base64;
import dev.oddbyte.droidbard.Droidbard;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Runs DroidGuard flows: fetches the dg program / vm, runs it in the dg library, and returns the token.
 */
final class Dg {
    static final int CBV = 2;
    static final String EP = "https://www.googleapis.com/androidantiabuse/v1/x/create?alt=PROTO&key=AIzaSyBofcZsgLSS7BOnBjZPEkk4rYwzOIz-lTI";
    static final String FLOW = "rcs_provisioning";
    static final int GVC = 264032035;
    static final String GVN = "26.40.32 (260400-995630914)";
    static final String LTX = "library.txt";
    static final String PUB = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxW77dCKJ8mhEIfXXdeidi7/7LMNM/fzwI+wj1Ed8xIKgTYWCnekRko3JxQb4Cv/gEL5hEA8e9lFs3V67VUL6hCo1FxysXj7Q8n3Kp7hARDkbiZ0mdk8bSanqrPAXTPx6pEL2ZOzfFCHEtJdhz5Ozp2C4XTKF1SBv/YbpsqSUJwdhG7ZPGjyCMRloMww6ITpGdVQ8lChklkCek0WPbz2UrY5RC1qIJKmmcB6KNxxE776Dn6QoYbhN5jPeVBp7lDD3UxjfVzTxKKDAome6fUVBop3dpcLM6rq3+nNT2YArgqTD1qtsVM9vHlcLaAYaPg82vtIN80iDUseMlVHgK+nf6wIDAQAB";
    static final String SFX = ".so";
    private final Context ctx;
    static File SOF;
    static byte[] PROG;
    static String PROGFLOW;
    static Map<String, String> CFG;

    /**
     * Creates a DroidGuard runner.
     * @param context the context
     */
    Dg(Context context) {
        this.ctx = context;
    }

    /**
     * Runs the current flow and returns the DroidGuard token.
     * @param str  the challenge, or null
     * @param str2 the provisioning session id
     * @param str3 the SIM auth temp token, or null
     * @param tel  the msisdn's profile
     * @return the token
     * @throws IOException when the endpoint, the vm download, the signature check, or the dg run fails
     */
    byte[] run(String str, String str2, String str3, Tel tel) throws IOException {
        if (tel != null) {
            CFG = tel.cfgMap();
        }
        if (PROG != null && this.flw.equals(PROGFLOW) && SOF != null && SOF.exists()) {
            Info.dg("droidguard: reusing cached program for " + this.flw);
            return shot(SOF, PROG, str, str2, str3, tel);
        }
        if (RcsClient.DGCACHE) {
            File ced = new File(this.ctx.getFilesDir(), "dg");
            File bcf = new File(ced, "bc_" + this.flw + ".bin");
            File vmf = new File(ced, "vm_" + this.flw + ".apk");
            if (bcf.exists() && vmf.exists()) {
                byte[] cprog = Http.rest(new FileInputStream(bcf));
                byte[] capk = Http.rest(new FileInputStream(vmf));
                File cdir = new File(this.ctx.getDir("dg", 0), "cached");
                File ca = new File(cdir, "the.apk");
                File cl = new File(cdir, "lib");
                cdir.mkdirs();
                cl.mkdirs();
                FileOutputStream cfo = new FileOutputStream(ca);
                cfo.write(capk);
                cfo.close();
                File cso = libs(ca, cl);
                if (cso == null) {
                    throw new IOException("cached vm apk carried no droidguard .so");
                }
                SOF = cso;
                PROG = cprog;
                PROGFLOW = this.flw;
                Info.dg("droidguard: DGCACHE loaded bc " + cprog.length + "B + vm " + capk.length + "B from disk, skipping fetch");
                return shot(cso, cprog, str, str2, str3, tel);
            }
            Info.dg("droidguard: DGCACHE requested but bc/vm not on disk, fetching");
        }
        Http http = new Http();
        byte[] bArrReq = req(tel);
        Info.dg("droidguard: requesting flow " + this.flw + ", " + bArrReq.length + " byte request");
        LinkedHashMap<String, String> linkedHashMap = new LinkedHashMap<>();
        linkedHashMap.put("User-Agent", "DroidGuard/" + GVC);
        Http.Rsp rspPost = http.post(EP, linkedHashMap, bArrReq, "application/x-protobuf");
        RcsClient.blk("droidguard endpoint", rspPost.head());
        if (rspPost.code != 200) {
            throw new IOException("droidguard endpoint answered " + rspPost.code + " " + rspPost.why);
        }
        Pbr pbr = new Pbr(rspPost.body);
        byte[] bArrBlob = null;
        byte[] bArrBlob2 = null;
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == CBV) {
                bArrBlob = pbr.blob();
            } else if (pbr.fld == CBV && pbr.wt == CBV) {
                bArrBlob2 = pbr.blob();
            } else {
                pbr.skip();
            }
        }
        if (bArrBlob == null) {
            throw new IOException("signed response carried no data field");
        }
        sigv(bArrBlob, bArrBlob2);
        Info.dg("droidguard: response signature verifies against google's");
        Pbr pbr2 = new Pbr(bArrBlob);
        byte[] bArrBlob3 = null;
        String str4 = null;
        byte[] bArrBlob4 = null;
        byte[] bArrBlob5 = null;
        while (pbr2.more()) {
            pbr2.next();
            if (pbr2.fld == 1 && pbr2.wt == CBV) {
                bArrBlob5 = pbr2.blob();
            } else if (pbr2.fld == CBV && pbr2.wt == CBV) {
                str4 = new String(pbr2.blob(), StandardCharsets.UTF_8);
            } else if (pbr2.fld == 3 && pbr2.wt == CBV) {
                bArrBlob4 = pbr2.blob();
            } else if (pbr2.fld == 5 && pbr2.wt == CBV) {
                bArrBlob3 = pbr2.blob();
            } else {
                pbr2.skip();
            }
        }
        Info.dg("droidguard: bytecode " + (bArrBlob5 == null ? 0 : bArrBlob5.length) + " bytes, apk " + (bArrBlob3 == null ? 0 : bArrBlob3.length) + " bytes, vmUrl " + str4);
        if (bArrBlob5 == null || bArrBlob5.length == 0) {
            throw new IOException("response carried no bytecode program");
        }
        if (bArrBlob3 == null || bArrBlob3.length == 0) {
            if (str4 == null || str4.isEmpty()) {
                throw new IOException("response carried neither a host apk nor a url for one");
            }
            // Messages (fork): a separately downloaded VM must come over https and match the checksum in Google's
            // signed answer (a VM inside the signed answer is already covered by its signature)
            if (!str4.regionMatches(true, 0, "https://", 0, 8)) throw new IOException("the VM link isn't https");
            Http.Rsp rsp = http.get(str4, null);
            if (rsp.code != 200) {
                throw new IOException("vm download answered " + rsp.code + " " + rsp.why);
            }
            bArrBlob3 = rsp.body;
            if (!sumMatches(bArrBlob4, bArrBlob3)) throw new IOException("the downloaded VM doesn't match its checksum");
            Info.dg("droidguard: fetched " + bArrBlob3.length + " byte host apk from vmUrl");
        }
        File file = new File(this.ctx.getDir("dg", 0), bArrBlob4 == null ? "nosum" : Sip.hex(bArrBlob4));
        File file2 = new File(file, "the.apk");
        File file4 = new File(file, "lib");
        file.mkdirs();
        file4.mkdirs();
        FileOutputStream fileOutputStream = new FileOutputStream(file2);
        try {
            fileOutputStream.write(bArrBlob3);
        } finally {
            fileOutputStream.close();
        }
        File soFile = libs(file2, file4);
        if (soFile == null) {
            throw new IOException("vm apk carried no droidguard .so");
        }
        Info.dg("droidguard: extracted vm .so " + soFile.getName());
        SOF = soFile;
        PROG = bArrBlob5;
        PROGFLOW = this.flw;
        File ed = new File(this.ctx.getFilesDir(), "dg");
        try (FileOutputStream bo = new FileOutputStream(new File(ed, "bc_" + this.flw + ".bin"));
             FileOutputStream ao = new FileOutputStream(new File(ed, "vm_" + this.flw + ".apk"))) {
            bo.write(bArrBlob5);
            ao.write(bArrBlob3);
            Info.dg("droidguard: dumped bytecode " + bArrBlob5.length + "B + vm apk " + bArrBlob3.length + "B to " + ed);
        } catch (IOException e) {
            Info.dg("droidguard: error dumping the program: " + e);
        }
        return shot(soFile, bArrBlob5, str, str2, str3, tel);
    }

    String mtk = "";
    String flw = FLOW;
    Map<String, String> bnd;
    String cke = "";
    int vrs = CBV;
    String psid;

    /**
     * Sets the ACS cookie to bind.
     * @param str the cookie, or null for none
     * @return this
     */
    Dg cke(String str) {
        this.cke = str == null ? "" : str;
        return this;
    }

    /**
     * Sets the content binding version.
     * @param n4 the version
     * @return this
     */
    Dg vrs(int n4) {
        this.vrs = n4;
        return this;
    }

    /**
     * Sets the provisioning session id for the snapshot map, when it differs from the salt.
     * @param str the session id
     * @return this
     */
    Dg ps(String str) {
        this.psid = str;
        return this;
    }

    /**
     * Sets the flow name.
     * @param str the flow, or null / empty for the default flow
     * @return this
     */
    Dg flow(String str) {
        this.flw = (str == null || str.isEmpty()) ? FLOW : str;
        return this;
    }

    /**
     * Sets a ready made binding map that replaces the snapshot.
     * @param map the bindings, or null to build them
     * @return this
     */
    Dg bind(Map<String, String> map) {
        this.bnd = map;
        return this;
    }

    /**
     * Sets the msisdn token to bind.
     * @param str the token, or null for none
     * @return this
     */
    Dg tok(String str) {
        this.mtk = str == null ? "" : str;
        return this;
    }

    /**
     * Runs a flow with a ready made binding map and no profile.
     * @param flow the flow name
     * @param map  the bindings
     * @return the token
     * @throws IOException when the run fails
     */
    byte[] svc(String flow, Map<String, String> map) throws IOException {
        return svc(flow, map, null);
    }

    /**
     * Runs a flow with a ready made binding map.
     * @param flow the flow name
     * @param map  the bindings
     * @param tel  the msisdn's profile
     * @return the token
     * @throws IOException when the run fails
     */
    byte[] svc(String flow, Map<String, String> map, Tel tel) throws IOException {
        return flow(flow).bind(map).run(null, null, null, tel);
    }

    /**
     * Hands a program to the dg library and returns its token.
     * @param soFile the dg library
     * @param bArr   the program
     * @param str    the challenge, or null
     * @param str2   the provisioning session id
     * @param str3   the SIM auth temp token, or null
     * @param tel    the msisdn's profile
     * @return the token
     * @throws IOException when the dg library returns no token
     */
    private byte[] shot(File soFile, byte[] bArr, String str, String str2, String str3, Tel tel) throws IOException {
        Map<String, String> mapSnap = this.bnd != null ? this.bnd : snap(str, str2, str3, tel, this.mtk, RcsClient.NOIID ? "" : Cid.nz(new Cid(this.ctx).get("iid")), this.cke, this.vrs, this.psid);
        RcsClient.blk("droidguard snapshot map", mapdump(mapSnap));
        int sz = mapSnap.size();
        String[] ks = new String[sz];
        String[] vs = new String[sz];
        int n = 0;
        for (Map.Entry<String, String> e : mapSnap.entrySet()) {
            ks[n] = e.getKey();
            vs[n] = e.getValue();
            n++;
        }
        String[] ck;
        String[] cv;
        if (CFG != null && !CFG.isEmpty()) {
            int cn = CFG.size();
            ck = new String[cn];
            cv = new String[cn];
            int ci = 0;
            for (Map.Entry<String, String> ce : CFG.entrySet()) {
                ck[ci] = ce.getKey();
                cv[ci] = ce.getValue();
                ci++;
            }
        } else {
            ck = new String[0];
            cv = new String[0];
        }
        java.util.LinkedHashMap<String, String> cm = new java.util.LinkedHashMap<>();
        for (int q = 0; q < ck.length; q++) {
            cm.put(ck[q], cv[q]);
        }
        if (!cm.containsKey("DBGMS")) {
            cm.put("DBGMS", new File(this.ctx.getExternalFilesDir(null), "gms.apk").getAbsolutePath());
        }
        int cz = cm.size();
        String[] ck2 = new String[cz];
        String[] cv2 = new String[cz];
        int cq = 0;
        for (Map.Entry<String, String> ce : cm.entrySet()) {
            ck2[cq] = ce.getKey();
            cv2[cq] = ce.getValue();
            cq++;
        }
        Droidbard.logs(true);
        Droidbard.configure(ck2, cv2);
        Info.dg("droidguard: running droidbard on " + soFile.getName() + " flow " + this.flw + ", " + sz + " snapshot bindings");
        byte[] bArr2 = Droidbard.run(soFile.getAbsolutePath(), bArr, ks, vs, this.flw);
        if (bArr2 == null || bArr2.length == 0) {
            throw new IOException("droidbard produced no token for flow " + this.flw);
        }
        Info.dg("droidguard: result is " + bArr2.length + " bytes");
        File tf = new File(new File(this.ctx.getFilesDir(), "dg"), "tok_" + this.flw + ".bin");
        try (FileOutputStream to = new FileOutputStream(tf)) {
            to.write(bArr2);
            Info.dg("droidguard: dumped token " + bArr2.length + "B to " + tf);
        } catch (IOException e) {
            Info.dg("droidguard: error dumping the token: " + e);
        }
        return bArr2;
    }

    /**
     * Checks the signature of a DroidGuard response.
     * @param bArr  the signed data
     * @param bArr2 the signature
     * @throws IOException when the signature is missing / doesn't verify / can't be checked
     */
    static void sigv(byte[] bArr, byte[] bArr2) throws IOException {
        if (bArr2 == null || bArr2.length == 0) {
            throw new IOException("signed response carried no signature field");
        }
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.decode(PUB, 0))));
            signature.update(bArr);
            if (!signature.verify(bArr2)) {
                throw new IOException("droidguard response signature did not verify");
            }
        } catch (GeneralSecurityException e) {
            throw new IOException("droidguard response signature check failed: " + String.valueOf(e), e);
        }
    }

    /**
     * Builds the DroidGuard request message.
     * @param tel the msisdn's profile
     * @return the encoded request
     */
    byte[] req(Tel tel) {
        Pbw pbw = new Pbw();
        pbw.str(1, this.flw);
        String fpk = this.bnd == null ? null : this.bnd.get("dg_package");
        pbw.str(CBV, fpk == null ? "com.google.android.apps.messaging" : fpk);
        Pbw pbw2 = new Pbw();
        pbw2.sub(1, pbw);
        String[][] strArr = {new String[]{"BOARD", Build.BOARD}, new String[]{"BOOTLOADER", Build.BOOTLOADER}, new String[]{"BRAND", Build.BRAND}, new String[]{"CPU_ABI", Build.CPU_ABI}, new String[]{"CPU_ABI2", Build.CPU_ABI2}, new String[]{"SUPPORTED_ABIS", abis()}, new String[]{"DEVICE", Build.DEVICE}, new String[]{"DISPLAY", Build.DISPLAY}, new String[]{"FINGERPRINT", Build.FINGERPRINT}, new String[]{"HARDWARE", Build.HARDWARE}, new String[]{"HOST", Build.HOST}, new String[]{"ID", Build.ID}, new String[]{"MANUFACTURER", Build.MANUFACTURER}, new String[]{"MODEL", Build.MODEL}, new String[]{"PRODUCT", Build.PRODUCT}, new String[]{"RADIO", Build.RADIO}, new String[]{"SERIAL", Build.SERIAL}, new String[]{"TAGS", Build.TAGS}, new String[]{"TIME", String.valueOf(0L)}, new String[]{"TYPE", Build.TYPE}, new String[]{"USER", Build.USER}, new String[]{"VERSION.CODENAME", Build.VERSION.CODENAME}, new String[]{"VERSION.INCREMENTAL", Build.VERSION.INCREMENTAL}, new String[]{"VERSION.RELEASE", Build.VERSION.RELEASE}, new String[]{"VERSION.SDK", Build.VERSION.SDK}, new String[]{"VERSION.SDK_INT", String.valueOf(Build.VERSION.SDK_INT)}};
        for (int n4 = 0; n4 < 26; n4++) {
            String[] strArr2 = strArr[n4];
            Pbw pbw3 = new Pbw();
            pbw3.str(1, strArr2[0]);
            String rv = strArr2[1] == null ? "" : strArr2[1];
            pbw3.str(CBV, Tel.rd(tel, strArr2[0], rv));
            pbw2.sub(CBV, pbw3);
        }
        pbw2.str(3, GVN);
        pbw2.bit(7, false);
        pbw2.bit(8, true);
        pbw2.num(13, GVC);
        pbw2.str(14, arch());
        return pbw2.out();
    }

    /**
     * Joins the supported ABIs with commas.
     * @return the ABI list, or an empty string when there is none
     */
    static String abis() {
        String[] strArr = Build.SUPPORTED_ABIS;
        if (strArr == null || strArr.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(strArr[0]);
        for (int i = 1; i < strArr.length; i++) {
            sb.append(',').append(strArr[i]);
        }
        return sb.toString();
    }

    /**
     * Gets the JVM architecture.
     * @return {@code os.arch}, or the primary ABI when unset
     */
    static String arch() {
        String property = System.getProperty("os.arch");
        return (property == null || property.isEmpty()) ? abi() : property;
    }

    /**
     * Gets the primary ABI.
     * @return the ABI, or {@code arm64-v8a} when the platform lists none
     */
    static String abi() {
        String[] strArr = Build.SUPPORTED_ABIS;
        return (strArr == null || strArr.length == 0) ? "arm64-v8a" : strArr[0];
    }

    /**
     * Unpacks the native dg libraries from a vm apk.
     * @param file  the apk
     * @param file2 the output folder
     * @return the dg library, or null when the apk has none
     * @throws IOException when the apk can't be read / a library can't be written
     */
    /**
     * Messages (fork): checks a downloaded VM against the checksum in Google's signed answer (SHA-256 or SHA-1).
     * @param sum  the checksum, or null
     * @param data the downloaded bytes
     * @return true when it matches
     */
    static boolean sumMatches(byte[] sum, byte[] data) {
        if (sum == null || sum.length == 0) return false;
        try {
            for (String alg : new String[]{"SHA-256", "SHA-1"}) {
                if (java.util.Arrays.equals(MessageDigest.getInstance(alg).digest(data), sum)) return true;
            }
        } catch (java.security.NoSuchAlgorithmException ex) {
            return false;
        }
        return false;
    }

    static File libs(File file, File file2) throws IOException {
        File primary = null;
        File first = null;
        ZipFile zipFile = new ZipFile(file);
        try {
            String want = null;
            ZipEntry ltx = zipFile.getEntry(LTX);
            if (ltx != null) {
                InputStream inputStream = zipFile.getInputStream(ltx);
                try {
                    want = "lib" + new String(Http.rest(inputStream), StandardCharsets.UTF_8).trim() + SFX;
                    // Messages (fork): the name from the package becomes a file name, so it may not climb out of
                    // the folder or name a sub folder
                    if (!want.matches("[A-Za-z0-9_.-]+") || want.contains("..")) {
                        throw new IOException("the VM names an invalid library: " + want);
                    }
                } finally {
                    inputStream.close();
                }
            }
            int nn = 0;
            if (want != null && !want.equals("lib" + SFX)) {
                ZipEntry e = zipFile.getEntry(want);
                if (e != null) {
                    File dst = new File(file2, want);
                    out(zipFile, e, dst);
                    primary = dst;
                    nn = 1;
                }
            }
            String pre = "lib/" + abi() + "/";
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (name.startsWith(pre) && name.endsWith(SFX)) {
                    String base = name.substring(name.lastIndexOf(47) + 1);
                    File dst = new File(file2, base);
                    out(zipFile, ze, dst);
                    if (first == null) {
                        first = dst;
                    }
                    if (want != null && base.equals(want)) {
                        primary = dst;
                    }
                    nn++;
                }
            }
            if (primary == null) {
                primary = first;
            }
            Info.dg("droidguard: unpacked " + nn + " native libraries, library.txt " + (want == null ? "absent" : want) + ", abi " + abi() + ", arch " + arch());
        } finally {
            zipFile.close();
        }
        return primary;
    }

    /**
     * Copies a zip entry to a file.
     * @param zipFile  the zip
     * @param zipEntry the entry
     * @param file     the destination
     * @throws IOException when reading / writing fails
     */
    static void out(ZipFile zipFile, ZipEntry zipEntry, File file) throws IOException {
        InputStream inputStream = zipFile.getInputStream(zipEntry);
        FileOutputStream fileOutputStream = new FileOutputStream(file);
        try {
            byte[] bArr = new byte[16384];
            while (true) {
                int i = inputStream.read(bArr);
                if (i <= 0) {
                    fileOutputStream.close();
                    inputStream.close();
                    return;
                }
                fileOutputStream.write(bArr, 0, i);
            }
        } catch (Throwable th) {
            fileOutputStream.close();
            inputStream.close();
            throw th;
        }
    }

    /**
     * Builds the binding map for a DroidGuard run.
     * @param str  the challenge, or null
     * @param str2 the provisioning session id
     * @param str3 the SIM auth temp token, or null
     * @param tel  the msisdn's profile
     * @param str4 the msisdn token
     * @param str5 the GMS instance id token
     * @param str6 the ACS cookie, or null
     * @param n4   the content binding version
     * @param str7 the provisioning session id, or null to bind the salt
     * @return the bindings
     */
    static Map<String, String> snap(String str, String str2, String str3, Tel tel, String str4, String str5, String str6, int n4, String str7) {
        LinkedHashMap linkedHashMap = new LinkedHashMap();
        linkedHashMap.put("APP_NAME", "com.google.android.apps.messaging");
        if (!tel.imsi.isEmpty()) {
            linkedHashMap.put("IMSI", bind(tel.imsi, str2));
        }
        if (!tel.imei.isEmpty()) {
            linkedHashMap.put("IMEI", bind(tel.imei, str2));
        }
        if (!tel.msis.isEmpty()) {
            linkedHashMap.put("MSISDN", bind(tel.msis, str2));
        }
        if (!str4.isEmpty()) {
            linkedHashMap.put("MSISDN_TOKEN", bind(str4, str2));
        }
        if (!str5.isEmpty()) {
            linkedHashMap.put("GMSCORE_IID_TOKEN", bind(str5, str2));
        }
        if (str6 != null && !str6.isEmpty()) {
            linkedHashMap.put("JIBE_ACS_COOKIE", bind(str6, str2));
        }
        linkedHashMap.put("PROVISIONING_SESSION_ID", bind(str7 == null ? str2 : str7, str2));
        if (n4 < CBV) {
            return linkedHashMap;
        }
        linkedHashMap.put("DROIDGUARD_SALT", h384(str2));
        linkedHashMap.put("DROIDGUARD_CONTENT_BINDING_VERSION", bind(String.valueOf(n4), str2));
        linkedHashMap.put("APP_NAME", bind("com.google.android.apps.messaging", str2));
        if (str3 != null && !str3.isEmpty()) {
            linkedHashMap.put("SIM_AUTH_TEMP_TOKEN", bind(str3, str2));
        }
        if (str != null && !str.isEmpty()) {
            linkedHashMap.put("DROIDGUARD_CHALLENGE", bind(str, str2));
        }
        return linkedHashMap;
    }

    /**
     * Binds a value to a session id.
     * @param str  the value, or null
     * @param str2 the session id
     * @return the SHA-384 hex of the two joined
     */
    static String bind(String str, String str2) {
        if (str == null) {
            str = "";
        }
        return h384(str + str2);
    }

    /**
     * Hashes a string with SHA-384.
     * @param str the string
     * @return the hex digest
     */
    static String h384(String str) {
        try {
            return Sip.hex(MessageDigest.getInstance("SHA-384").digest(str.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-384", e);
        }
    }

    /**
     * Hashes a string with SHA-256.
     * @param str the string
     * @return the hex digest
     */
    static String hash(String str) {
        try {
            return Sip.hex(MessageDigest.getInstance("SHA-256").digest(str.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }

    /**
     * Formats a map as key = value lines.
     * @param map the map
     * @return the text
     */
    static String mapdump(Map<String, String> map) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : map.entrySet()) {
            sb.append(entry.getKey()).append(" = ").append(entry.getValue()).append('\n');
        }
        return sb.toString();
    }

    /**
     * Wraps a token in a version 2 envelope.
     * @param bArr the token
     * @param str  the flow
     * @return the encoded envelope
     */
    static byte[] env(byte[] bArr, String str) {
        Pbw pbw = new Pbw();
        pbw.num(1, 2L);
        pbw.str(CBV, Base64.encodeToString(bArr, CBV));
        pbw.str(3, str);
        return pbw.out();
    }

    /**
     * Writes a string field when it is set.
     * @param pbw the writer
     * @param n4  the field number
     * @param str the value, or null
     */
    static void sopt(Pbw pbw, int n4, String str) {
        if (str != null && !str.isEmpty()) {
            pbw.str(n4, str);
        }
    }

    /**
     * Wraps a token in a version 1 envelope.
     * @param bArr the token
     * @param str  the salt
     * @param tel  the msisdn's profile
     * @param str2 the field 7 value, or null
     * @param str3 the field 8 value, or null
     * @param str4 the field 9 value, or null
     * @param str5 the field 10 value, or null
     * @return the encoded envelope
     */
    static byte[] env1(byte[] bArr, String str, Tel tel, String str2, String str3, String str4, String str5) {
        Pbw pbw = new Pbw();
        pbw.num(1, 1L);
        pbw.str(CBV, Base64.encodeToString(bArr, CBV));
        pbw.str(3, str);
        sopt(pbw, 4, tel.imsi);
        sopt(pbw, 5, tel.imei);
        sopt(pbw, 6, tel.msis);
        sopt(pbw, 7, str2);
        sopt(pbw, 8, str3);
        sopt(pbw, 9, str4);
        sopt(pbw, 10, str5);
        return pbw.out();
    }
}
