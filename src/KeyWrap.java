// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): keeps secret keys in app preferences encrypted with a key that never leaves the Android Keystore.
package dev.oddbyte.jivingjibe;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Encrypts secret bytes (like the MLS device key) with AES-256-GCM under an Android Keystore key, for storing in
 * app preferences. Stored form: {@code ks1:} + Base64(12 byte IV || ciphertext with tag).
 */
final class KeyWrap {
    private static final String ALIAS = "messages-key-wrap-v1";
    private static final String PREFIX = "ks1:";
    private static final byte[] AAD = "messages key wrap v1".getBytes(StandardCharsets.UTF_8);

    private KeyWrap() {
    }

    /** Tells if a stored value is in the encrypted form. */
    static boolean isWrapped(String stored) {
        return stored != null && stored.startsWith(PREFIX);
    }

    /**
     * Encrypts secret bytes for storing.
     * @param secret the bytes
     * @return the stored form
     * @throws GeneralSecurityException when the Keystore key can't be made or used
     * @throws IOException when the Keystore can't load
     */
    static String wrap(byte[] secret) throws GeneralSecurityException, IOException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        cipher.updateAAD(AAD);
        byte[] iv = cipher.getIV();
        byte[] sealed = cipher.doFinal(secret);
        byte[] out = Arrays.copyOf(iv, iv.length + sealed.length);
        System.arraycopy(sealed, 0, out, iv.length, sealed.length);
        return PREFIX + Base64.encodeToString(out, Base64.NO_WRAP);
    }

    /**
     * Reads secret bytes back: decrypts the encrypted form, or decodes an older plain Base64 value.
     * @param stored the stored form
     * @return the bytes
     * @throws GeneralSecurityException when the value doesn't decrypt (wrong key, tampered)
     * @throws IOException when the Keystore can't load
     */
    static byte[] unwrap(String stored) throws GeneralSecurityException, IOException {
        if (!isWrapped(stored)) return Base64.decode(stored, Base64.NO_WRAP);
        byte[] in = Base64.decode(stored.substring(PREFIX.length()), Base64.NO_WRAP);
        if (in.length < 12 + 16) throw new GeneralSecurityException("stored key is too short");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, in, 0, 12));
        cipher.updateAAD(AAD);
        return cipher.doFinal(in, 12, in.length - 12);
    }

    /** Loads the Keystore key, making it on first use. */
    private static synchronized SecretKey key() throws GeneralSecurityException, IOException { // one key even when threads race
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        java.security.Key old = ks.getKey(ALIAS, null);
        if (old instanceof SecretKey) return (SecretKey) old;
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return gen.generateKey();
    }
}
