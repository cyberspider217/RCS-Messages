// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kururin
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.util.Base64;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Messages (fork): receives RCS file transfers (pictures, videos, voice messages, files). An incoming
 * message whose part is application/vnd.gsma.rcs-ft-http+xml (GSMA RCC.07 FT over HTTP) carries a
 * small XML document that names the file and a download link on the RCS content server; this reads it,
 * downloads the file into files/shared/rcs and hands back its uri, so the row lands like an MMS picture.
 */
final class RcsFt {
    /** The largest file downloaded right away. */
    static final long MAX = 50L * 1024 * 1024;

    private static final Pattern INFO = Pattern.compile(
            "<(?:[A-Za-z0-9_.-]+:)?file-info\\b([^>]*)>(.*?)</(?:[A-Za-z0-9_.-]+:)?file-info>", Pattern.DOTALL);
    private static final Pattern DATA = Pattern.compile("<(?:[A-Za-z0-9_.-]+:)?data\\b([^>]*)/?>", Pattern.DOTALL);

    private RcsFt() {}

    /** One file of a transfer document. */
    static final class Info {
        String name = "";
        String type = "";
        long size = -1;
        String url = "";
        String until = "";
    }

    /** A downloaded file. */
    static final class Got {
        final String uri;
        final String type;
        final String name;

        Got(String uri, String type, String name) {
            this.uri = uri;
            this.type = type;
            this.name = name;
        }
    }

    /**
     * Reads the file entry (not the thumbnail) of a FT-HTTP document.
     * @param xml the document
     * @return the entry, or null when the document names no file link
     */
    static Info parse(String xml) {
        Matcher m = INFO.matcher(xml);
        Info fb = null;
        while (m.find()) {
            String at = m.group(1), in = m.group(2);
            String ty = attr(at, "type");
            Info f = new Info();
            f.name = un(nz(Tgm.xtag(in, "file-name")));
            f.type = un(nz(Tgm.xtag(in, "content-type")));
            try {
                f.size = Long.parseLong(nz(Tgm.xtag(in, "file-size")).trim());
            } catch (NumberFormatException ex) {
                f.size = -1;
            }
            Matcher d = DATA.matcher(in);
            if (d.find()) {
                f.url = un(attr(d.group(1), "url"));
                f.until = un(attr(d.group(1), "until"));
            }
            if (f.url.isEmpty()) continue;
            if ("file".equalsIgnoreCase(ty)) return f;
            if (!"thumbnail".equalsIgnoreCase(ty) && fb == null) fb = f;
        }
        return fb;
    }

    /**
     * Downloads the file of a transfer into files/shared/rcs. Tries w/ the RCS token first (like the
     * upload), then w/o it when the server refuses that, and follows up to 3 redirects.
     * @param cx any context
     * @param f  the file entry
     * @param tk the RCS token, or null
     * @return the stored file
     * @throws IOException when the link expired, the file is too big, or the download fails
     */
    static Got fetch(Context cx, Info f, byte[] tk) throws IOException {
        if (f.size > MAX) throw new IOException("file is " + f.size + " bytes, over the " + MAX + " byte limit");
        if (!f.until.isEmpty()) {
            try {
                if (java.time.OffsetDateTime.parse(f.until).toInstant().isBefore(java.time.Instant.now()))
                    throw new IOException("the download link expired at " + f.until);
            } catch (java.time.format.DateTimeParseException ex) {
                RcsClient.p("ft: unreadable until " + f.until + ", downloading anyway");
            }
        }
        Http h = new Http();
        String url = f.url;
        Http.Rsp r = null;
        boolean auth = tk != null;
        for (int hop = 0; hop < 6; hop++) {
            LinkedHashMap<String, String> hd = new LinkedHashMap<>();
            hd.put("user-agent", Tgm.UAG);
            if (auth) hd.put("authorization", "Bearer " + Base64.encodeToString(tk, 2));
            r = h.get(url, hd);
            RcsClient.p("ft: download " + (auth ? "w/ token" : "w/o token") + " answered " + r.code);
            if ((r.code == 401 || r.code == 403) && auth) {
                auth = false;
                continue;
            }
            if (r.code >= 300 && r.code < 400 && r.hd("location") != null && hop < 5) {
                url = r.hd("location");
                continue;
            }
            break;
        }
        if (r == null || r.code != 200) throw new IOException("download answered " + (r == null ? "nothing" : r.code + " " + r.why));
        if (r.body.length == 0) throw new IOException("download answered 200 with no data");
        if (r.body.length > MAX) throw new IOException("downloaded file is over the size limit");
        String ty = !f.type.isEmpty() ? f.type : nz(r.hd("content-type"));
        if (ty.isEmpty()) ty = "application/octet-stream";
        ty = ty.split(";")[0].trim().toLowerCase(Locale.ROOT);
        File out = Shared.make(cx, "rcs", ext(f.name, ty));
        try (FileOutputStream os = new FileOutputStream(out)) {
            os.write(r.body);
        }
        RcsClient.p("ft: stored " + r.body.length + " byte " + ty);
        return new Got(Shared.uri(cx, out).toString(), ty, f.name);
    }

    /**
     * Names a received file for the notification and the chat list.
     * @param ty the media type
     * @return Photo, Video, Voice message, or File
     */
    static String label(String ty) {
        String t = ty == null ? "" : ty.toLowerCase(Locale.ROOT);
        return t.startsWith("image/") ? "Photo" : t.startsWith("video/") ? "Video"
                : t.startsWith("audio/") ? "Voice message" : "File";
    }

    private static String ext(String name, String ty) {
        int dot = name == null ? -1 : name.lastIndexOf('.');
        if (dot >= 0 && dot < name.length() - 1) {
            String e = name.substring(dot + 1).toLowerCase(Locale.ROOT);
            if (e.matches("[a-z0-9]{1,8}")) return e;
        }
        String e = android.webkit.MimeTypeMap.getSingleton().getExtensionFromMimeType(ty);
        return e == null || e.isEmpty() ? "bin" : e;
    }

    private static String attr(String at, String nm) {
        Matcher m = Pattern.compile("(?:^|\\s)" + nm + "\\s*=\\s*\"([^\"]*)\"").matcher(at);
        if (m.find()) return m.group(1);
        m = Pattern.compile("(?:^|\\s)" + nm + "\\s*=\\s*'([^']*)'").matcher(at);
        return m.find() ? m.group(1) : "";
    }

    private static String un(String s) {
        return s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&amp;", "&");
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    /**
     * Reads the FT-HTTP part of a message body.
     * @param pb the message body
     * @return the document, or an empty string when the message has none
     * @throws IOException when the body does not decode
     */
    static String doc(byte[] pb) throws IOException {
        byte[] b = RcsClient.pbl(pb, Tgm.FTT);
        return b.length == 0 ? "" : new String(b, StandardCharsets.UTF_8);
    }
}
