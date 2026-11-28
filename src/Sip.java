// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.os.Build;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.UUID;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Minimal SIP over TLS client that sends RCS chat messages through the carrier IMS.
 */
final class Sip {
    static final String ALLOW = "INVITE, ACK, BYE, CANCEL, NOTIFY, OPTIONS, MESSAGE";
    static final String PANI = "3GPP-E-UTRAN-FDD";
    static final String TAGS = ";+g.oma.sip-im;+g.3gpp.iari-ref=\"urn%3Aurn-7%3A3gpp-application.ims.iari.rcse.im,urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.geopush,urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.fthttp,urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.chatbot\";#=0.92;#=1;#=1.9";
    private String cnonce;
    private final String host;
    private final String imei;
    private InputStream in;
    private int lport;
    private int nc;
    private String nnc;
    private OutputStream os;
    private final String pass;
    private String qop;
    private String rlm;
    private SSLSocket sk;
    private final String user;
    static final int[] PORTS = {443, 5223};
    static final String UA = "IM-client/OMA1.0 " + Build.MANUFACTURER + "/" + Build.MODEL + "-" + Build.VERSION.SDK_INT + " RcsClient/1.0";
    private final Random rg = new Random();
    private final String cid = rnd(16);
    private final String ftag = rnd(10);
    private String lip = "127.0.0.1";
    private int cseq = 1;
    private int exp = 3600;
    private final ArrayList<String> route = new ArrayList<>();

    /**
     * Makes a client.
     * @param str  the server host
     * @param str2 the user number
     * @param str3 the password
     * @param str4 the IMEI
     */
    Sip(String str, String str2, String str3, String str4) {
        this.host = str;
        this.user = str2;
        this.pass = str3;
        this.imei = str4;
    }

    /**
     * Opens the TLS connection.
     * @throws IOException when no port connects
     */
    void open() throws IOException {
        int[] iArr = PORTS;
        int length = iArr.length;
        IOException iOException = null;
        int i = 0;
        while (i < length) {
            int i2 = iArr[i];
            try {
                SSLSocket sSLSocket = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
                sSLSocket.connect(new InetSocketAddress(this.host, i2), 20000);
                sSLSocket.setSoTimeout(30000);
                sSLSocket.startHandshake();
                this.sk = sSLSocket;
                this.os = sSLSocket.getOutputStream();
                this.in = sSLSocket.getInputStream();
                this.lip = sSLSocket.getLocalAddress().getHostAddress();
                this.lport = sSLSocket.getLocalPort();
                RcsClient.p("sip: connected to " + this.host + ":" + i2 + " from " + this.lip + ":" + this.lport);
                return;
            } catch (IOException e) {
                RcsClient.p("sip: port " + i2 + " refused: " + String.valueOf(e));
                i++;
                iOException = e;
            }
        }
        if (iOException != null) {
            throw iOException;
        }
        throw new IOException("no ports to try");
    }

    /**
     * Closes the connection.
     */
    void close() {
        if (this.sk == null) {
            return;
        }
        try {
            this.sk.close();
        } catch (IOException e) {
            RcsClient.p("sip: close: " + String.valueOf(e));
        }
    }

    /**
     * Stores the service route from a response and logs its associated uri.
     * @param rs the response
     */
    private void svc(Rs rs) {
        this.route.clear();
        Iterator<String> it = rs.hds("service-route").iterator();
        while (it.hasNext()) {
            this.route.add(it.next());
        }
        String strHd = rs.hd("p-associated-uri");
        if (strHd != null) {
            RcsClient.p("sip: associated uri " + strHd);
        }
        if (!this.route.isEmpty()) {
            RcsClient.p("sip: service route " + String.valueOf(this.route));
        }
    }

    /**
     * Sends a text as a SIP MESSAGE and logs the answer.
     * @param str  the recipient number
     * @param str2 the text
     * @throws IOException when the socket write / read fails
     */
    void msg(String str, String str2) throws IOException {
        this.cseq++;
        String string = UUID.randomUUID().toString();
        String string2 = Instant.now().toString();
        StringBuilder sb = new StringBuilder();
        sb.append("From: <tel:").append(this.user).append(">\r\n");
        sb.append("To: <tel:").append(str).append(">\r\n");
        sb.append("NS: imdn <urn:ietf:params:imdn>\r\n");
        sb.append("imdn.Message-ID: ").append(string).append("\r\n");
        sb.append("DateTime: ").append(string2).append("\r\n");
        sb.append("imdn.Disposition-Notification: positive-delivery, display\r\n");
        sb.append("\r\n");
        sb.append("Content-Type: text/plain; charset=utf-8\r\n");
        sb.append("Content-Length: ").append(str2.getBytes(StandardCharsets.UTF_8).length).append("\r\n");
        sb.append("\r\n");
        sb.append(str2);
        byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        StringBuilder sb2 = new StringBuilder();
        sb2.append("MESSAGE tel:").append(str).append(" SIP/2.0\r\n");
        top(sb2, "MESSAGE", str);
        sb2.append("Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.msg\"\r\n");
        sb2.append("P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.oma.cpm.msg\r\n");
        sb2.append("Content-Type: message/cpim\r\n");
        sb2.append("Content-Length: ").append(bytes.length).append("\r\n\r\n");
        sb2.append((CharSequence) sb);
        RcsClient.blk("sip message out", sb2.toString());
        Rs rsTx = tx(sb2.toString());
        RcsClient.blk("sip message", rsTx.head());
        if (rsTx.code < 200 || rsTx.code >= 300) {
            RcsClient.p("sip: message refused " + rsTx.code + " " + rsTx.why);
            return;
        }
        RcsClient.p("sip: message accepted, id " + string);
    }

    /**
     * Appends the common request headers.
     * @param sb   the request builder
     * @param str  the method
     * @param str2 the target number
     */
    private void top(StringBuilder sb, String str, String str2) {
        sb.append("Call-Id: ").append(this.cid).append("\r\n");
        sb.append("CSeq: ").append(this.cseq).append(' ').append(str).append("\r\n");
        sb.append("From: <tel:").append(this.user).append(">;tag=").append(this.ftag).append("\r\n");
        sb.append("To: <tel:").append(str2).append(">\r\n");
        sb.append("Via: SIP/2.0/TLS ").append(this.lip).append(':').append(this.lport).append(";branch=z9hG4bK").append(rnd(10)).append(";rport\r\n");
        sb.append("Max-Forwards: 70\r\n");
        Iterator<String> it = this.route.iterator();
        while (it.hasNext()) {
            sb.append("Route: ").append(it.next()).append("\r\n");
        }
        sb.append("Contact: <sip:").append(this.user).append('@').append(this.lip).append(':').append(this.lport).append(";transport=tls>\r\n");
        sb.append("P-Preferred-Identity: <tel:").append(this.user).append(">\r\n");
        sb.append("User-Agent: ").append(UA).append("\r\n");
        sb.append("Allow: ").append(ALLOW).append("\r\n");
        sb.append("P-Access-Network-Info: ").append(PANI).append("\r\n");
        if (this.nnc != null) {
            sb.append("Authorization: ").append(dig(str, "sip:" + this.host)).append("\r\n");
        }
    }

    /**
     * Builds a digest Authorization header value.
     * @param str  the method
     * @param str2 the request uri
     * @return the header value
     */
    private String dig(String str, String str2) {
        String strHa1 = md5(this.user + ":" + this.rlm + ":" + this.pass);
        String strHa2 = md5(str + ":" + str2);
        if (this.qop == null) {
            String strMd5 = md5(strHa1 + ":" + this.nnc + ":" + strHa2);
            return "Digest username=\"" + this.user + "\",uri=\"" + str2 + "\",algorithm=MD5,realm=\"" + this.rlm + "\",nonce=\"" + this.nnc + "\",response=\"" + strMd5 + "\"";
        }
        this.nc++;
        String strNc = String.format(Locale.US, "%08x", this.nc);
        String strMd5 = md5(strHa1 + ":" + this.nnc + ":" + strNc + ":" + this.cnonce + ":" + this.qop + ":" + strHa2);
        return "Digest username=\"" + this.user + "\",uri=\"" + str2 + "\",algorithm=MD5,realm=\"" + this.rlm + "\",nonce=\"" + this.nnc + "\",response=\"" + strMd5 + "\",nc=" + strNc + ",qop=" + this.qop + ",cnonce=\"" + this.cnonce + "\"";
    }

    /**
     * Sends a request and reads its final response.
     * @param str the full request text
     * @return the final response
     * @throws IOException when the socket write / read fails / the peer closes
     */
    private Rs tx(String str) throws IOException {
        Rs rsRx;
        RcsClient.blk("sip request", str);
        this.os.write(str.getBytes(StandardCharsets.UTF_8));
        this.os.flush();
        while (true) {
            rsRx = rx();
            if (rsRx.code < 100 || rsRx.code >= 200) {
                break;
            }
            RcsClient.p("sip: provisional " + rsRx.code + " " + rsRx.why);
        }
        return rsRx;
    }

    /**
     * Reads a response from the connection.
     * @return the response
     * @throws IOException when the peer closes / the status line is invalid
     */
    private Rs rx() throws IOException {
        Rs rs = new Rs();
        String strLine = Http.line(this.in);
        if (strLine == null) {
            throw new IOException("peer closed before answering");
        }
        int iIndexOf = strLine.indexOf(32);
        int iIndexOf2 = iIndexOf < 0 ? -1 : strLine.indexOf(32, iIndexOf + 1);
        if (iIndexOf < 0) {
            throw new IOException("bad response line: " + strLine);
        }
        rs.code = Integer.parseInt(strLine.substring(iIndexOf + 1, iIndexOf2 < 0 ? strLine.length() : iIndexOf2).trim());
        rs.why = iIndexOf2 < 0 ? "" : strLine.substring(iIndexOf2 + 1).trim();
        while (true) {
            String strLine2 = Http.line(this.in);
            if (strLine2 == null || strLine2.isEmpty()) {
                break;
            }
            int iIndexOf3 = strLine2.indexOf(58);
            if (iIndexOf3 >= 0) {
                String lowerCase = strLine2.substring(0, iIndexOf3).trim().toLowerCase(Locale.US);
                String strTrim = strLine2.substring(iIndexOf3 + 1).trim();
                List<String> arrayList = rs.h.get(lowerCase);
                if (arrayList == null) {
                    arrayList = new ArrayList<>();
                    rs.h.put(lowerCase, arrayList);
                }
                arrayList.add(strTrim);
            }
        }
        String strHd = rs.hd("content-length");
        int i = strHd != null ? Integer.parseInt(strHd.trim()) : 0;
        if (i > 0) {
            rs.body = new String(Http.exact(this.in, i), StandardCharsets.UTF_8);
        }
        return rs;
    }

    /**
     * Hashes a string w/ MD5.
     * @param str the input
     * @return the lower case hex digest
     * @throws IllegalStateException when the platform has no MD5
     */
    static String md5(String str) {
        try {
            return hex(MessageDigest.getInstance("MD5").digest(str.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no MD5", e);
        }
    }

    /**
     * Converts bytes to lower case hex.
     * @param bArr the bytes
     * @return the hex string
     */
    static String hex(byte[] bArr) {
        StringBuilder sb = new StringBuilder(bArr.length * 2);
        for (byte b : bArr) {
            sb.append(Character.forDigit((b >> 4) & 15, 16));
            sb.append(Character.forDigit(b & 15, 16));
        }
        return sb.toString();
    }

    /**
     * Makes a random string of lower case letters and digits.
     * @param i the length
     * @return the string
     */
    private String rnd(int i) {
        StringBuilder sb = new StringBuilder(i);
        for (int i2 = 0; i2 < i; i2++) {
            sb.append("abcdefghijklmnopqrstuvwxyz0123456789".charAt(this.rg.nextInt("abcdefghijklmnopqrstuvwxyz0123456789".length())));
        }
        return sb.toString();
    }
}
