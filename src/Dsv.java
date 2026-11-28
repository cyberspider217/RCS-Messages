// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.ContextWrapper;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.LinkedHashMap;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Local socket server that runs DroidGuard flows for other processes.
 */
final class Dsv {
    static final String SOCK = "droidbard";

    /**
     * Starts the server thread.
     */
    static void start() {
        new Thread(new Runnable() {
            /**
             * Runs the accept loop.
             */
            @Override
            public void run() {
                loop();
            }
        }, "dsv").start();
    }

    /**
     * Listens on the {@link #SOCK} socket and serves requests forever.
     */
    static void loop() {
        LocalServerSocket srv;
        try {
            srv = new LocalServerSocket(SOCK);
        } catch (IOException e) {
            RcsClient.p("dsv: listen failed " + e);
            return;
        }
        RcsClient.p("dsv: listening on @" + SOCK);
        while (true) {
            try {
                serve(srv.accept());
            } catch (IOException | JSONException e) {
                RcsClient.p("dsv: request error " + e);
            }
        }
    }

    /**
     * Serves a flow request from a client and writes back a status byte plus the result / error text.
     * @param c the client socket
     * @throws IOException   when the socket read/write fails
     * @throws JSONException when the request isn't valid json / lacks {@code flow} or {@code map}
     */
    static void serve(LocalSocket c) throws IOException, JSONException {
        DataInputStream in = new DataInputStream(c.getInputStream());
        DataOutputStream out = new DataOutputStream(c.getOutputStream());
        byte[] rb = new byte[in.readInt()];
        in.readFully(rb);
        JSONObject o = new JSONObject(new String(rb, StandardCharsets.UTF_8));
        String flow = o.getString("flow");
        JSONObject mo = o.getJSONObject("map");
        LinkedHashMap<String, String> m = new LinkedHashMap<>();
        Iterator<String> it = mo.keys();
        while (it.hasNext()) {
            String k = it.next();
            m.put(k, mo.getString(k));
        }
        RcsClient.p("dsv: req flow=" + flow + " keys=" + m.size());
        byte[] res;
        Context cx = new ContextWrapper(RcsClient.CTX) {
            /**
             * Reports the Google Messages package name.
             * @return the package name
             */
            @Override
            public String getPackageName() {
                return "com.google.android.apps.messaging";
            }
        };
        try {
            res = new Dg(cx).svc(flow, m);
        } catch (IOException | RuntimeException t) {
            RcsClient.p("dsv: svc failed " + t);
            byte[] eb = ("" + t).getBytes(StandardCharsets.UTF_8);
            out.writeByte(1);
            out.writeInt(eb.length);
            out.write(eb);
            out.flush();
            c.close();
            return;
        }
        RcsClient.p("dsv: svc ok " + res.length + " bytes");
        out.writeByte(0);
        out.writeInt(res.length);
        out.write(res);
        out.flush();
        c.close();
    }
}
