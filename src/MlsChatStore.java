// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Stores encrypted MLS state and durable send and receive handoffs per conversation. */
final class MlsChatStore {
    private static final String ALIAS = "mls-chat-store-v1";
    private static final byte[] AAD = new byte[]{77, 108, 115, 67, 104, 97, 116, 83, 116, 111, 114, 101, 1};
    private static final ConcurrentHashMap<Path, Object> MON = new ConcurrentHashMap<>();
    private final File dir;
    private final SecretKey key;

    /**
     * Opens the app's no-backup MLS store and gets its Android Keystore key.
     *
     * @param cx app context
     * @return the encrypted chat store
     * @throws IOException              when directory creation fails
     * @throws GeneralSecurityException when Android Keystore access fails
     */
    static MlsChatStore open(Context cx) throws IOException, GeneralSecurityException {
        return new MlsChatStore(cx.getNoBackupFilesDir(), key(cx.getNoBackupFilesDir()));
    }

    /**
     * Creates a store with an injected JCA secret (for host tests).
     *
     * @param dir the no-backup directory
     * @param key the AES key for authenticated encryption
     * @throws IOException when the directory can't be created
     */
    MlsChatStore(File dir, SecretKey key) throws IOException {
        if (key == null) throw new IllegalArgumentException("MLS store needs a key");
        this.dir = dir.getCanonicalFile();
        this.key = key;
        Files.createDirectories(this.dir.toPath());
    }

    /**
     * Reads the committed MLS state for a line and conversation.
     *
     * @param line the account line
     * @param chat the conversation identifier
     * @return the state and current revision
     * @throws IOException              when stored data is invalid
     * @throws GeneralSecurityException when authentication fails
     */
    Snapshot load(String line, String chat) throws IOException, GeneralSecurityException {
        Path file = path(line, chat);
        return txn(file, () -> snap(read(file, line, chat)));
    }

    /**
     * Commits an accepted MLS state update, with no outbox / receive record.
     *
     * @param line the account line
     * @param chat the conversation identifier
     * @param rev  the expected current revision
     * @param next the accepted opaque MLS state
     * @return the new revision
     * @throws IOException              when the revision is stale / the write fails
     * @throws GeneralSecurityException when authentication / encryption fails
     */
    long advance(String line, String chat, long rev, byte[] next) throws IOException, GeneralSecurityException {
        req(line, chat, next);
        Path file = path(line, chat);
        return txn(file, () -> {
            Data d = read(file, line, chat);
            expect(d, rev);
            d.rev = inc(d.rev);
            d.state = cp(next);
            write(file, line, chat, d);
            return d.rev;
        });
    }

    /**
     * Commits the next MLS state with its ciphertext and message ID as a send.
     *
     * @param line  the account line
     * @param chat  the conversation identifier
     * @param rev   the expected current revision
     * @param next  the opaque next MLS state
     * @param msgId the message ID for this wire message
     * @param wire  the opaque ciphertext bytes
     * @return the committed outbox item and its new revision
     * @throws IOException              when the revision is stale / the atomic write fails
     * @throws GeneralSecurityException when authentication / encryption fails
     */
    SendResult send(String line, String chat, long rev, byte[] next, byte[] msgId, byte[] wire)
            throws IOException, GeneralSecurityException {
        req(line, chat, next, msgId, wire);
        Path file = path(line, chat);
        return txn(file, () -> {
            Data d = read(file, line, chat);
            for (Outbox row : d.out) {
                if (Arrays.equals(row.msgId, msgId)) {
                    if (row.base == rev && Arrays.equals(row.stateHash, hash(next)) && Arrays.equals(row.wire, wire)) {
                        return new SendResult(row, d.rev);
                    }
                    throw new IOException("message ID already has a different committed send");
                }
            }
            if (has(d.ack, msgId)) throw new IOException("MLS already acknowledged this message ID");
            expect(d, rev);
            d.rev = inc(d.rev);
            d.state = cp(next);
            Outbox row = new Outbox(rev, d.rev, msgId, wire, hash(next));
            d.out.add(row);
            write(file, line, chat, d);
            return new SendResult(row, d.rev);
        });
    }

    /**
     * Returns the durable send items until their network ack commits.
     *
     * @param line the account line
     * @param chat the conversation identifier
     * @return a copy of the pending outbox
     * @throws IOException              when stored data is invalid
     * @throws GeneralSecurityException when authentication fails
     */
    List<Outbox> pending(String line, String chat) throws IOException, GeneralSecurityException {
        Path file = path(line, chat);
        return txn(file, () -> Collections.unmodifiableList(new ArrayList<>(read(file, line, chat).out)));
    }

    /**
     * Commits a network ack (a repeated ack doesn't change the revision).
     *
     * @param line  the account line
     * @param chat  the conversation identifier
     * @param rev   the expected current revision
     * @param msgId the acknowledged message ID
     * @return the current revision after the ack
     * @throws IOException              when the revision is stale / the ID isn't pending
     * @throws GeneralSecurityException when authentication / encryption fails
     */
    long ack(String line, String chat, long rev, byte[] msgId) throws IOException, GeneralSecurityException {
        req(line, chat, msgId);
        Path file = path(line, chat);
        return txn(file, () -> {
            Data d = read(file, line, chat);
            if (has(d.ack, msgId)) return d.rev;
            expect(d, rev);
            int at = outAt(d.out, msgId);
            if (at < 0) throw new IOException("acknowledged message ID is not pending");
            d.out.remove(at);
            d.ack.add(cp(msgId));
            d.rev = inc(d.rev);
            write(file, line, chat, d);
            return d.rev;
        });
    }

    /**
     * Commits the next MLS state, replay ID, and authenticated plaintext before the DB handoff.
     *
     * @param line     the account line
     * @param chat     the conversation identifier
     * @param rev      the expected current revision
     * @param next     the opaque next MLS state
     * @param replayId the authenticated message replay ID
     * @param plain    the authenticated plaintext
     * @return the new revision / the current revision for an identical pending replay
     * @throws IOException              when the revision is stale / the replay differs / the write fails
     * @throws GeneralSecurityException when authentication / encryption fails
     */
    long receive(String line, String chat, long rev, byte[] next, byte[] replayId, byte[] plain)
            throws IOException, GeneralSecurityException {
        return receive(line, chat, rev, next, replayId, plain, "");
    }

    /**
     * Saves the authenticated sender with its plaintext for crash recovery.
     * @param line     the account line
     * @param chat     the conversation identifier
     * @param rev      the revision the caller read
     * @param next     the MLS state after the receive
     * @param replayId the replay ID
     * @param plain    the plaintext
     * @param from     the sender line
     * @return the revision after the commit
     * @throws IOException              when the revision is stale / the replay differs / the write fails
     * @throws GeneralSecurityException when authentication / encryption fails
     */
    long receive(String line, String chat, long rev, byte[] next, byte[] replayId, byte[] plain, String from)
            throws IOException, GeneralSecurityException {
        req(line, chat, next, replayId, plain);
        Path file = path(line, chat);
        return txn(file, () -> {
            Data d = read(file, line, chat);
            if (has(d.seen, replayId)) {
                int at = rxAt(d.rx, replayId);
                if (at >= 0) {
                    ReceiveRecord old = d.rx.get(at);
                    if (old.base == rev && Arrays.equals(old.stateHash, hash(next))
                            && Arrays.equals(old.plain, plain) && old.from.equals(from)) return d.rev;
                }
                throw new IOException("replayed message ID was already consumed");
            }
            expect(d, rev);
            d.rev = inc(d.rev);
            d.state = cp(next);
            d.seen.add(cp(replayId));
            d.rx.add(new ReceiveRecord(rev, d.rev, replayId, plain, hash(next), from));
            write(file, line, chat, d);
            return d.rev;
        });
    }

    /**
     * Returns the pending authenticated receive records for the DB handoff.
     *
     * @param line the account line
     * @param chat the conversation identifier
     * @return the pending records
     * @throws IOException              when stored data is invalid
     * @throws GeneralSecurityException when authentication fails
     */
    List<ReceiveRecord> pendingReceive(String line, String chat) throws IOException, GeneralSecurityException {
        Path file = path(line, chat);
        return txn(file, () -> Collections.unmodifiableList(new ArrayList<>(read(file, line, chat).rx)));
    }

    /**
     * Marks a receive record as handed to the DB, keeping replay protection.
     *
     * @param line     the account line
     * @param chat     the conversation identifier
     * @param rev      the expected current revision
     * @param replayId the authenticated message replay ID
     * @return the current revision after completion
     * @throws IOException              when the revision is stale / the record isn't pending
     * @throws GeneralSecurityException when authentication / encryption fails
     */
    long completeReceive(String line, String chat, long rev, byte[] replayId)
            throws IOException, GeneralSecurityException {
        req(line, chat, replayId);
        Path file = path(line, chat);
        return txn(file, () -> {
            Data d = read(file, line, chat);
            if (has(d.done, replayId)) return d.rev;
            expect(d, rev);
            int at = rxAt(d.rx, replayId);
            if (at < 0) throw new IOException("receive handoff ID is not pending");
            d.rx.remove(at);
            d.done.add(cp(replayId));
            d.rev = inc(d.rev);
            write(file, line, chat, d);
            return d.rev;
        });
    }

    /** Stores the state model exposed by load. */
    static final class Snapshot {
        private final long rev;
        private final byte[] state;
        /**
         * Makes a snapshot.
         * @param rev   the revision
         * @param state the opaque MLS state bytes
         */
        private Snapshot(long rev, byte[] state) { this.rev = rev; this.state = cp(state); }
        /** @return revision used for the next transition */
        long revision() { return rev; }
        /** @return opaque MLS state bytes */
        byte[] state() { return cp(state); }
    }

    /** Stores a committed outgoing ciphertext and message ID. */
    static final class Outbox {
        private final long base;
        private final long rev;
        private final byte[] msgId;
        private final byte[] wire;
        private final byte[] stateHash;
        /**
         * Makes an outbox item.
         * @param base      the revision before the send
         * @param rev       the revision after the send commit
         * @param msgId     the message ID
         * @param wire      the wire bytes
         * @param stateHash the hash of the committed state
         */
        private Outbox(long base, long rev, byte[] msgId, byte[] wire, byte[] stateHash) {
            this.base = base; this.rev = rev; this.msgId = cp(msgId); this.wire = cp(wire); this.stateHash = cp(stateHash);
        }
        /** @return committed message ID */
        byte[] messageId() { return cp(msgId); }
        /** @return exact wire bytes to retry */
        byte[] wire() { return cp(wire); }
        /** @return revision after the send commit */
        long revision() { return rev; }
    }

    /** Stores an authenticated plaintext pending database handoff. */
    static final class ReceiveRecord {
        private final long base;
        private final long rev;
        private final byte[] replayId;
        private final byte[] plain;
        private final byte[] stateHash;
        final String from;
        /**
         * Makes a receive record.
         * @param base      the revision before the receive
         * @param rev       the revision after the receive commit
         * @param replayId  the replay ID
         * @param plain     the plaintext
         * @param stateHash the hash of the committed state
         * @param from      the sender line
         */
        private ReceiveRecord(long base, long rev, byte[] replayId, byte[] plain, byte[] stateHash, String from) {
            this.from = from;
            this.base = base; this.rev = rev; this.replayId = cp(replayId);
            this.plain = cp(plain); this.stateHash = cp(stateHash);
        }
        /** @return authenticated replay ID */
        byte[] replayId() { return cp(replayId); }
        /** @return authenticated plaintext */
        byte[] plaintext() { return cp(plain); }
        /** @return revision after receive commit */
        long revision() { return rev; }
    }

    /** Stores the outgoing item and its commit revision. */
    static final class SendResult {
        private final Outbox item;
        private final long rev;
        /**
         * Makes a send result.
         * @param item the outbox item
         * @param rev  the revision after the commit
         */
        private SendResult(Outbox item, long rev) { this.item = item; this.rev = rev; }
        /** @return the committed outbox item */
        Outbox item() { return item; }
        /** @return current revision */
        long revision() { return rev; }
    }

    /**
     * Runs an operation under its conversation lock.
     * @param file the conversation file
     * @param job  the operation to run
     * @return the result of the operation
     * @throws IOException              when the lock is invalid / the operation fails
     * @throws GeneralSecurityException when the operation fails authentication
     */
    private interface Job<T> { T txn() throws IOException, GeneralSecurityException; }

    /** Acquires the JVM and process lock for a conversation. */
    private <T> T txn(Path file, Job<T> job) throws IOException, GeneralSecurityException {
        Object mon = MON.computeIfAbsent(file, p -> new Object());
        synchronized (mon) {
            Path lp = file.resolveSibling(file.getFileName().toString() + ".lock");
            try (FileChannel ch = FileChannel.open(lp, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 FileLock lock = ch.lock()) {
                if (!lock.isValid()) throw new IOException("MLS store lock is invalid");
                return job.txn();
            }
        }
    }

    /**
     * Reads and authenticates a conversation file.
     * @param file the conversation file
     * @param line the account line
     * @param chat the conversation identifier
     * @return the records, empty when the file is missing
     * @throws IOException              when the file is short / invalid
     * @throws GeneralSecurityException when authentication fails
     */
    private Data read(Path file, String line, String chat) throws IOException, GeneralSecurityException {
        if (!Files.exists(file)) return new Data();
        byte[] enc = Files.readAllBytes(file);
        if (enc.length < 28) throw new IOException("MLS chat store ended early");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Arrays.copyOf(enc, 12)));
        c.updateAAD(aad(line, chat));
        byte[] raw = c.doFinal(enc, 12, enc.length - 12);
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(raw))) {
            int v = in.readInt();
            if (v != 1 && v != 2) throw new IOException("unsupported MLS chat store version");
            Data d = new Data();
            d.rev = in.readLong();
            if (d.rev < 0) throw new IOException("MLS chat revision is invalid");
            d.state = bytes(in);
            int n = count(in);
            for (int x = 0; x < n; x++) d.out.add(new Outbox(in.readLong(), in.readLong(), bytes(in), bytes(in), bytes(in)));
            n = count(in);
            for (int x = 0; x < n; x++) {
                d.ack.add(bytes(in));
            }
            n = count(in);
            for (int x = 0; x < n; x++) {
                d.seen.add(bytes(in));
            }
            n = count(in);
            for (int x = 0; x < n; x++) d.done.add(bytes(in));
            n = count(in);
            for (int x = 0; x < n; x++) {
                d.rx.add(new ReceiveRecord(in.readLong(), in.readLong(), bytes(in), bytes(in), bytes(in), v == 2 ? in.readUTF() : ""));
            }
            if (in.read() != -1) throw new IOException("trailing bytes in MLS chat store");
            return d;
        }
    }

    /**
     * Encrypts all conversation records and atomically replaces the store file.
     * @param file the conversation file
     * @param line the account line
     * @param chat the conversation identifier
     * @param d    the records to save
     * @throws IOException              when the write / the read-back fails
     * @throws GeneralSecurityException when encryption fails
     */
    private void write(Path file, String line, String chat, Data d) throws IOException, GeneralSecurityException {
        byte[] raw;
        try (ByteArrayOutputStream buf = new ByteArrayOutputStream(); DataOutputStream out = new DataOutputStream(buf)) {
            out.writeInt(2);
            out.writeLong(d.rev);
            bytes(out, d.state);
            out.writeInt(d.out.size());
            for (Outbox row : d.out) {
                out.writeLong(row.base); out.writeLong(row.rev); bytes(out, row.msgId); bytes(out, row.wire); bytes(out, row.stateHash);
            }
            out.writeInt(d.ack.size());
            for (byte[] id : d.ack) bytes(out, id);
            out.writeInt(d.seen.size());
            for (byte[] id : d.seen) bytes(out, id);
            out.writeInt(d.done.size());
            for (byte[] id : d.done) bytes(out, id);
            out.writeInt(d.rx.size());
            for (ReceiveRecord row : d.rx) {
                out.writeLong(row.base); out.writeLong(row.rev); bytes(out, row.replayId);
                bytes(out, row.plain); bytes(out, row.stateHash); out.writeUTF(row.from);
            }
            out.flush();
            raw = buf.toByteArray();
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        c.updateAAD(aad(line, chat));
        byte[] iv = c.getIV();
        byte[] enc = cat(iv, c.doFinal(raw));
        Path tmp = Files.createTempFile(file.getParent(), ".mls-chat-", ".tmp");
        try {
            try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.WRITE)) {
                ByteBuffer b = ByteBuffer.wrap(enc);
                while (b.hasRemaining()) ch.write(b);
                ch.force(true);
            }
            Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            try (FileChannel ch = FileChannel.open(file.getParent(), StandardOpenOption.READ)) { ch.force(true); }
            if (!Arrays.equals(enc, Files.readAllBytes(file))) throw new IOException("MLS chat store read-back differs");
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /**
     * Maps an exact line and conversation pair to a file name.
     * @param line the account line
     * @param chat the conversation identifier
     * @return the file path
     * @throws GeneralSecurityException when SHA-256 is missing
     */
    private Path path(String line, String chat) throws GeneralSecurityException {
        req(line, chat);
        byte[] h = MessageDigest.getInstance("SHA-256").digest(aad(line, chat));
        StringBuilder s = new StringBuilder("mls-chat-");
        for (byte b : h) s.append(String.format("%02x", b & 255));
        return dir.toPath().resolve(s + ".bin");
    }

    /**
     * Builds authenticated data from length-prefixed UTF-8 line and conversation values.
     * @param line the account line
     * @param chat the conversation identifier
     * @return the authenticated data
     * @throws GeneralSecurityException when packing fails
     */
    private static byte[] aad(String line, String chat) throws GeneralSecurityException {
        try (ByteArrayOutputStream buf = new ByteArrayOutputStream(); DataOutputStream out = new DataOutputStream(buf)) {
            out.write(AAD);
            bytes(out, line.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            bytes(out, chat.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            out.flush();
            return buf.toByteArray();
        } catch (IOException ex) {
            throw new GeneralSecurityException(ex);
        }
    }

    /**
     * Loads or creates the non-exportable Android Keystore AES key.
     * @param dir the store folder
     * @return the AES key
     * @throws GeneralSecurityException when the keystore refuses
     * @throws IOException              when the lock / the folder fails
     */
    private static SecretKey key(File dir) throws GeneralSecurityException, IOException {
        Files.createDirectories(dir.toPath());
        Path lockPath = dir.getCanonicalFile().toPath().resolve("mls-chat-key.lock");
        Object mon = MON.computeIfAbsent(lockPath, p -> new Object());
        synchronized (mon) {
            try (FileChannel ch = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 FileLock lock = ch.lock()) {
                if (!lock.isValid()) throw new IOException("MLS key lock is invalid");
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                java.security.Key old = ks.getKey(ALIAS, null);
                if (old instanceof SecretKey) return (SecretKey) old;
                KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                g.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build());
                return g.generateKey();
            }
        }
    }

    /**
     * Copies a loaded state into the public snapshot type.
     * @param d the loaded records
     * @return the snapshot
     */
    private static Snapshot snap(Data d) { return new Snapshot(d.rev, d.state); }

    /**
     * Rejects transitions whose caller used a stale revision.
     * @param d   the loaded records
     * @param rev the revision the caller read
     * @throws IOException when {@code rev} differs from the stored revision
     */
    private static void expect(Data d, long rev) throws IOException {
        if (d.rev != rev) throw new IOException("stale MLS chat revision");
    }

    /**
     * Advances a revision without wrapping it.
     * @param rev the revision
     * @return the next revision
     * @throws IOException when {@code rev} is the maximum
     */
    private static long inc(long rev) throws IOException {
        if (rev == Long.MAX_VALUE) throw new IOException("MLS chat revision exhausted");
        return rev + 1;
    }

    /**
     * Checks identifiers and byte references before storage work begins.
     * @param line   the account line
     * @param chat   the conversation identifier
     * @param values the byte values to check
     */
    private static void req(String line, String chat, byte[]... values) {
        if (line == null || line.isEmpty() || chat == null || chat.isEmpty()) throw new IllegalArgumentException("MLS store needs a line and conversation");
        for (byte[] value : values) {
            if (value == null) throw new IllegalArgumentException("MLS store needs byte values");
        }
    }

    /**
     * Copies a byte array.
     * @param b the bytes
     * @return the copy
     */
    private static byte[] cp(byte[] b) { return b.clone(); }

    /**
     * Checks if a saved ID list has an ID.
     * @param rows the saved IDs
     * @param id   the ID to find
     * @return true when the ID is in the list
     */
    private static boolean has(List<byte[]> rows, byte[] id) {
        for (byte[] row : rows) {
            if (Arrays.equals(row, id)) return true;
        }
        return false;
    }

    /**
     * Finds an outbox item by message ID.
     * @param rows the outbox items
     * @param id   the message ID
     * @return the index / -1 when no item matches
     */
    private static int outAt(List<Outbox> rows, byte[] id) {
        int x = 0;
        while (x < rows.size()) {
            if (Arrays.equals(rows.get(x).msgId, id)) return x;
            x++;
        }
        return -1;
    }

    /**
     * Finds a pending receive record by replay ID.
     * @param rows the pending records
     * @param id   the replay ID
     * @return the index / -1 when no record matches
     */
    private static int rxAt(List<ReceiveRecord> rows, byte[] id) {
        int x = 0;
        while (x < rows.size()) {
            if (Arrays.equals(rows.get(x).replayId, id)) return x;
            x++;
        }
        return -1;
    }

    /**
     * Reads and checks a record count against remaining input bytes.
     * @param in the input
     * @return the count
     * @throws IOException when the count is invalid
     */
    private static int count(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > in.available()) throw new IOException("invalid MLS chat store count");
        return n;
    }

    /**
     * Reads a length-prefixed byte field.
     * @param in the input
     * @return the bytes
     * @throws IOException when the field size is invalid
     */
    private static byte[] bytes(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > in.available()) throw new IOException("invalid MLS chat store field size");
        byte[] b = new byte[n];
        in.readFully(b);
        return b;
    }

    /**
     * Writes a length-prefixed byte field.
     * @param out the output
     * @param b   the bytes
     * @throws IOException when the write fails
     */
    private static void bytes(DataOutputStream out, byte[] b) throws IOException { out.writeInt(b.length); out.write(b); }


    /**
     * Computes a one-way commitment to an opaque MLS state.
     * @param b the state bytes
     * @return the SHA-256 digest
     * @throws GeneralSecurityException when SHA-256 is missing
     */
    private static byte[] hash(byte[] b) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }
    /**
     * Joins nonce and authenticated ciphertext.
     * @param a the nonce
     * @param b the ciphertext
     * @return the joined bytes
     */
    private static byte[] cat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /** Holds mutable records during a locked transaction. */
    private static final class Data {
        long rev;
        byte[] state = new byte[0];
        final List<Outbox> out = new ArrayList<>();
        final List<byte[]> ack = new ArrayList<>();
        final List<byte[]> seen = new ArrayList<>();
        final List<byte[]> done = new ArrayList<>();
        final List<ReceiveRecord> rx = new ArrayList<>();
    }
}
