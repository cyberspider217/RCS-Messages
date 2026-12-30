// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): the end-to-end encryption (MLS) side of changing who's in an encrypted RCS group.
// UNTESTED: written from Google Messages' request layout and RCC.16, never run against real phones.
package dev.oddbyte.jivingjibe;

import android.content.Context;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Builds the MLS part that Google Messages adds to a member change in an encrypted group, and keeps the new
 * encryption state only once the server took the change.
 *
 * <h2>The MLS part ("control message")</h2>
 * {1 control message id, 2 client message, 3 epoch authenticator before the change}, where the client message is
 * {2 WelcomeCommitBundle (people added) or 3 CommitBundle (person removed), 4 {1 true}}:
 * <ul>
 *   <li>WelcomeCommitBundle: 1 commit list, 2 Welcome, 3 GroupInfo, 4 epoch authenticator, 5 ratchet tree</li>
 *   <li>CommitBundle: 1 commit list, 3 GroupInfo, 4 epoch authenticator</li>
 * </ul>
 * The commit list is an MLS vector of MLSMessages (here: one commit). AddGroupUsers carries the part in field 6,
 * KickGroupUsers in field 9.
 *
 * <h2>Not done yet</h2>
 * Leaving an encrypted group (Google Messages sends a "remove me" proposal; we leave without one) and renaming
 * it (Google Messages encrypts the name).
 */
final class EncryptedGroupChat {
    /** Native MLS operations used here (see mls/src/lib.rs). */
    private static final int TREE_ADD_ONE = 11, ADD_MANY = 13, REMOVE_MEMBERS = 14, GROUP_INFO = 10;

    /** AddGroupUsers / KickGroupUsers field that carries the MLS part. */
    static final int ADD_FIELD = 6, REMOVE_FIELD = 9;

    private EncryptedGroupChat() {
    }

    /** Sends the member change request with the MLS part; throws when the server says no. */
    interface Sender {
        void send(byte[] mlsPart) throws IOException;
    }

    /**
     * Tells if a group chat is end-to-end encrypted on this line (it has an MLS group that hasn't ended).
     * @param context   any context
     * @param db        the app database
     * @param ownNumber this phone's number in the group
     * @param groupId   the RCS group id
     * @return true for an encrypted group
     */
    static boolean isEncrypted(Context context, Db db, String ownNumber, String groupId) {
        String mlsGroup = db.gv("mg:" + ownNumber + ":" + groupId);
        if (mlsGroup.isEmpty()) return false;
        try {
            return !Mtg.over(MlsIn.open(context, ownNumber), mlsGroup.getBytes(StandardCharsets.UTF_8));
        } catch (IOException | GeneralSecurityException | IllegalStateException ex) {
            // fail closed: a group that has encryption but can't be read is treated as encrypted, so nothing about
            // it (like a new name) goes out unencrypted
            RcsClient.p("group " + groupId + ": can't read its encryption state, treating it as encrypted: " + ex);
            return true;
        }
    }

    /**
     * Adds people to an encrypted group: claims their encryption keys, makes the commit and Welcome, sends them
     * with the request, and keeps the new state once the server took it.
     * @param context   any context
     * @param db        the app database
     * @param ownNumber this phone's number in the group
     * @param groupId   the RCS group id
     * @param token     the RCS registration token
     * @param numbers   the people to add, in E.164
     * @param sender    sends the AddGroupUsers request with the MLS part
     * @throws IOException              when a key, the request or the server fails
     * @throws GeneralSecurityException when the encryption store fails
     */
    static void addPeople(Context context, Db db, String ownNumber, String groupId, byte[] token, String[] numbers,
                          Sender sender) throws IOException, GeneralSecurityException {
        Tgm keyServer = RcsClient.kds(context.getSharedPreferences(Cid.PRF, 0), ownNumber);
        List<byte[]> keyPackages = Tgm.ckps(keyServer.krpc("ClaimKeyPackages",
                keyServer.ckp(token, Mtg.khs(db, numbers), numbers)));
        if (keyPackages.size() < numbers.length) {
            throw new IOException("got encryption keys for " + keyPackages.size() + " of " + numbers.length + " new member(s)");
        }
        MlsIn.Lin line = MlsIn.open(context, ownNumber);
        byte[] mlsGroup = mlsGroupOf(db, ownNumber, groupId);
        String controlId = RcsMls.mxid(UUID.randomUUID());
        synchronized (MlsIn.lk(ownNumber)) {
            MlsChatStore.Snapshot saved = line.stor.load(ownNumber, MlsIn.CHAT);
            byte[][] before = MlsNative.exe(MlsNative.STA, Mtg.inpt(line, saved.state(), mlsGroup));
            byte[] authBefore = before[2];
            boolean one = keyPackages.size() == 1;
            byte[][] added = one
                    ? MlsNative.exe(TREE_ADD_ONE, Mtg.inpt(line, before[0], mlsGroup, keyPackages.get(0), new byte[0]))
                    : MlsNative.exe(ADD_MANY, Mtg.inpt(line, before[0], mlsGroup,
                            MlsNative.pack(keyPackages.toArray(new byte[0][])), new byte[0]));
            byte[] commit = added[1];
            byte[][] welcomes = MlsNative.unpack(added[2]);
            if (welcomes.length != 1) throw new IOException("adding made " + welcomes.length + " Welcome messages");
            byte[][] accepted = MlsNative.exe(MlsNative.ACC, Mtg.inpt(line, added[0], mlsGroup));
            // the encryption keys came from the key server for these numbers: every new member must have a
            // certificate that names one of them, or nothing is sent
            checkNewMembers(before[4], accepted[3], numbers);
            byte[][] info = MlsNative.exe(GROUP_INFO, Mtg.inpt(line, accepted[0], mlsGroup));
            // info: state, GroupInfo, ratchet tree, epoch, epoch authenticator
            byte[] bundle = Tgm.gfb(commitList(commit), welcomes[0], info[1], info[4], info[2]);
            sender.send(controlMessage(controlId, 2, bundle, authBefore));
            line.stor.advance(ownNumber, MlsIn.CHAT, saved.revision(), info[0]);
            db.sv("mx:" + ownNumber + ":c:" + controlId, "1");
        }
        RcsClient.p("group " + groupId + ": encrypted add of " + numbers.length + " number(s) committed");
    }

    /**
     * Removes one person from an encrypted group: finds all their devices in the group, removes them in one
     * commit, sends it with the request, and keeps the new state once the server took it.
     * @param context   any context
     * @param db        the app database
     * @param ownNumber this phone's number in the group
     * @param groupId   the RCS group id
     * @param number    the person to remove, in E.164
     * @param sender    sends the KickGroupUsers request with the MLS part
     * @throws IOException              when the person isn't in the encrypted group, or the request fails
     * @throws GeneralSecurityException when the encryption store fails
     */
    static void removePerson(Context context, Db db, String ownNumber, String groupId, String number, Sender sender)
            throws IOException, GeneralSecurityException {
        MlsIn.Lin line = MlsIn.open(context, ownNumber);
        byte[] mlsGroup = mlsGroupOf(db, ownNumber, groupId);
        String controlId = RcsMls.mxid(UUID.randomUUID());
        synchronized (MlsIn.lk(ownNumber)) {
            MlsChatStore.Snapshot saved = line.stor.load(ownNumber, MlsIn.CHAT);
            byte[][] before = MlsNative.exe(MlsNative.STA, Mtg.inpt(line, saved.state(), mlsGroup));
            byte[] authBefore = before[2];
            byte[] members = memberIndexes(before[4], number);
            byte[][] removed = MlsNative.exe(REMOVE_MEMBERS, Mtg.inpt(line, before[0], mlsGroup, members, new byte[0]));
            byte[][] accepted = MlsNative.exe(MlsNative.ACC, Mtg.inpt(line, removed[0], mlsGroup));
            byte[][] info = MlsNative.exe(GROUP_INFO, Mtg.inpt(line, accepted[0], mlsGroup));
            Pbw bundle = new Pbw();
            bundle.raw(1, commitList(removed[1]));
            bundle.raw(3, info[1]);
            bundle.raw(4, info[4]);
            sender.send(controlMessage(controlId, 3, bundle.out(), authBefore));
            line.stor.advance(ownNumber, MlsIn.CHAT, saved.revision(), info[0]);
            db.sv("mx:" + ownNumber + ":c:" + controlId, "1");
        }
        RcsClient.p("group " + groupId + ": encrypted removal committed");
    }

    /**
     * After leaving: forgets the group's encryption on this phone, so nothing more is encrypted to it.
     * @param db        the app database
     * @param ownNumber this phone's number in the group
     * @param groupId   the RCS group id
     */
    static void forget(Db db, String ownNumber, String groupId) {
        db.del("mg:" + ownNumber + ":" + groupId);
    }

    /** Reads the MLS group id of an RCS group. */
    private static byte[] mlsGroupOf(Db db, String ownNumber, String groupId) throws IOException {
        String mlsGroup = db.gv("mg:" + ownNumber + ":" + groupId);
        if (mlsGroup.isEmpty()) throw new IOException("this group isn't end-to-end encrypted");
        return mlsGroup.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Finds the member (leaf) indexes of every device of a number in the group's member list.
     * @param roster the packed roster from the status call: rows of {4 byte index, certificate chain, key}
     * @param number the number, in E.164
     * @return the indexes, four bytes each
     * @throws IOException when the number isn't in the encrypted group
     */
    private static byte[] memberIndexes(byte[] roster, String number) throws IOException {
        ByteArrayOutputStream found = new ByteArrayOutputStream();
        for (byte[][] member : members(roster)) {
            if (names(member, number)) found.write(member[0], 0, 4);
        }
        if (found.size() == 0) throw new IOException("this person isn't in the encrypted group");
        return found.toByteArray();
    }

    /**
     * Checks the members an add brought in: each new device's certificate must name one of the added numbers, and
     * its key must match the certificate. Members that were already there aren't checked again.
     * @param before  the packed roster before the add
     * @param after   the packed roster after the add
     * @param numbers the numbers that were added, in E.164
     * @throws IOException when a new device doesn't belong to an added number
     */
    private static void checkNewMembers(byte[] before, byte[] after, String[] numbers) throws IOException {
        java.util.Set<String> known = new java.util.HashSet<>();
        for (byte[][] member : members(before)) known.add(java.util.Base64.getEncoder().encodeToString(member[2]));
        for (byte[][] member : members(after)) {
            if (known.contains(java.util.Base64.getEncoder().encodeToString(member[2]))) continue;
            boolean ours = false;
            for (String number : numbers) if (names(member, number)) ours = true;
            if (!ours) throw new IOException("a new encryption key doesn't belong to the people being added");
            try {
                if (!java.util.Arrays.equals(leaf(member).getPublicKey().getEncoded(), member[2])) {
                    throw new IOException("a new member's key differs from its certificate");
                }
            } catch (GeneralSecurityException ex) {
                throw new IOException("can't read a new member's certificate: " + ex.getMessage(), ex);
            }
        }
    }

    /** Splits a packed roster into its rows: {4 byte index, certificate chain, key}. */
    private static List<byte[][]> members(byte[] roster) throws IOException {
        List<byte[][]> rows = new ArrayList<>();
        for (byte[] row : MlsNative.unpack(roster)) {
            byte[][] fields = MlsNative.unpack(row);
            if (fields.length != 3 || fields[0].length != 4) throw new IOException("MLS member list is invalid");
            rows.add(fields);
        }
        return rows;
    }

    /** Reads a member's leaf certificate. */
    private static X509Certificate leaf(byte[][] member) throws IOException, GeneralSecurityException {
        byte[][] chain = MlsNative.unpack(member[1]);
        if (chain.length == 0) throw new IOException("MLS member has no certificate");
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(chain[0]));
    }

    /** Tells if a member's certificate names a number (tel:). */
    private static boolean names(byte[][] member, String number) throws IOException {
        try {
            return MlsIn.tels(leaf(member), number);
        } catch (GeneralSecurityException ex) {
            return false;
        }
    }

    /**
     * Builds the control message: {1 id, 2 {kind bundle, 4 {1 true}}, 3 epoch authenticator before the change}.
     * @param controlId  the control message id
     * @param kind       2 for a WelcomeCommitBundle, 3 for a CommitBundle
     * @param bundle     the bundle
     * @param authBefore the epoch authenticator before the change
     */
    private static byte[] controlMessage(String controlId, int kind, byte[] bundle, byte[] authBefore) {
        Pbw flag = new Pbw();
        flag.bit(1, true);
        Pbw client = new Pbw();
        client.raw(kind, bundle);
        client.raw(4, flag.out());
        Pbw control = new Pbw();
        control.str(1, controlId);
        control.raw(2, client.out());
        control.raw(3, authBefore);
        return control.out();
    }

    /**
     * Wraps one commit as an MLS vector of MLSMessages (RFC 9420 variable-length size, then the bytes), the form
     * incoming commit lists use.
     * @param commit the commit MLSMessage
     * @return the commit list
     */
    static byte[] commitList(byte[] commit) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int n = commit.length;
        if (n < 0x40) {
            out.write(n);
        } else if (n < 0x4000) {
            out.write(0x40 | n >> 8);
            out.write(n & 0xff);
        } else {
            out.write(0x80 | n >>> 24 & 0x3f);
            out.write(n >> 16 & 0xff);
            out.write(n >> 8 & 0xff);
            out.write(n & 0xff);
        }
        out.write(commit, 0, commit.length);
        return out.toByteArray();
    }
}
