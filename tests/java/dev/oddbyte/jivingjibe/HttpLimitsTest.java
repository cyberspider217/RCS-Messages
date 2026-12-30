// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): checks that Http.read refuses oversized or endless responses before taking the memory.
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.charset.StandardCharsets;

public final class HttpLimitsTest {
    private static final long LIMIT = 50L * 1024 * 1024;
    private static int failures;

    public static void main(String[] args) {
        accepts("small body", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", bytes("hello"), 5);
        accepts("small chunked body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", bytes(""), 5);
        refuses("2 GB content-length", "HTTP/1.1 200 OK\r\nContent-Length: 2000000000\r\n\r\n", endless());
        refuses("10^12 content-length", "HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\n", endless());
        refuses("endless body w/o a length", "HTTP/1.1 200 OK\r\n\r\n", endless());
        refuses("one huge chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7fffffff\r\n", endless());
        refuses("negative chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n", endless());
        refuses("endless small chunks", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", endlessChunks());
        refuses("endless header line", "HTTP/1.1 200 OK\r\nX: ", endless());
        refuses("trickling past the deadline", "HTTP/1.1 200 OK\r\n\r\n",
                Http.deadline(endless(), System.currentTimeMillis() - 1));
        System.out.println(failures == 0 ? "HttpLimitsTest: all passed" : "HttpLimitsTest: " + failures + " failed");
        System.exit(failures == 0 ? 0 : 1);
    }

    private static void accepts(String name, String head, InputStream body, int size) {
        try {
            Http.Rsp r = Http.read(join(head, body), LIMIT);
            check(name, r.code == 200 && r.body.length == size, "read " + r.body.length + " bytes");
        } catch (IOException | RuntimeException | OutOfMemoryError e) {
            check(name, false, e.toString());
        }
    }

    private static void refuses(String name, String head, InputStream body) {
        try {
            Http.Rsp r = Http.read(join(head, body), LIMIT);
            check(name, false, "read " + r.body.length + " bytes");
        } catch (IOException e) {
            check(name, true, "refused: " + e.getMessage());
        } catch (RuntimeException | OutOfMemoryError e) {
            check(name, false, "crashed: " + e);
        }
    }

    private static void check(String name, boolean ok, String detail) {
        System.out.println((ok ? "ok    " : "FAIL  ") + name + " - " + detail);
        if (!ok) failures++;
    }

    private static InputStream join(String head, InputStream body) {
        return new SequenceInputStream(new ByteArrayInputStream(head.getBytes(StandardCharsets.ISO_8859_1)), body);
    }

    private static InputStream bytes(String s) {
        return new ByteArrayInputStream(s.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static InputStream endless() {
        return new InputStream() {
            @Override
            public int read() {
                return 'a';
            }

            @Override
            public int read(byte[] b, int off, int len) {
                java.util.Arrays.fill(b, off, off + len, (byte) 'a');
                return len;
            }
        };
    }

    private static InputStream endlessChunks() {
        byte[] chunk = ("1000\r\n" + "a".repeat(4096) + "\r\n").getBytes(StandardCharsets.ISO_8859_1);
        return new InputStream() {
            private int at;

            @Override
            public int read() {
                int b = chunk[at];
                at = (at + 1) % chunk.length;
                return b;
            }
        };
    }
}
