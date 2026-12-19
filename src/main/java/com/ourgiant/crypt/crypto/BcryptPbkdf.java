package com.ourgiant.crypt.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * bcrypt_pbkdf, the key derivation OpenSSH uses for passphrase-protected private keys
 * ({@code openssh-key-v1} with kdf "bcrypt"). A port of OpenBSD's {@code bcrypt_pbkdf.c}: each
 * round hashes with SHA-512, then runs an expensive Blowfish key schedule (EksBlowfish) over it.
 */
public final class BcryptPbkdf {

    private static final int BCRYPT_WORDS = 8;
    private static final int BCRYPT_HASHSIZE = BCRYPT_WORDS * 4;
    private static final byte[] MAGIC = "OxychromaticBlowfishSwatDynamite".getBytes(StandardCharsets.US_ASCII);

    private BcryptPbkdf() {
    }

    /**
     * @param password the passphrase bytes (UTF-8, as {@code ssh-keygen} reads them)
     * @param salt     the salt from the key file (16 bytes when OpenSSH writes it)
     * @param keyLen   how many bytes to derive (cipher key + IV)
     * @param rounds   the round count from the key file (OpenSSH's default is 16)
     */
    public static byte[] derive(byte[] password, byte[] salt, int keyLen, int rounds) {
        if (rounds < 1 || keyLen < 1 || keyLen > BCRYPT_HASHSIZE * BCRYPT_HASHSIZE || salt.length == 0) {
            throw new IllegalArgumentException("Invalid bcrypt_pbkdf parameters");
        }
        MessageDigest sha512;
        try {
            sha512 = MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        byte[] key = new byte[keyLen];
        int stride = (keyLen + BCRYPT_HASHSIZE - 1) / BCRYPT_HASHSIZE;
        int amt = (keyLen + stride - 1) / stride;
        byte[] sha2pass = sha512.digest(password);
        byte[] countSalt = Arrays.copyOf(salt, salt.length + 4);
        Eks eks = new Eks();
        int remaining = keyLen;
        for (int count = 1; remaining > 0; count++) {
            countSalt[salt.length] = (byte) (count >>> 24);
            countSalt[salt.length + 1] = (byte) (count >>> 16);
            countSalt[salt.length + 2] = (byte) (count >>> 8);
            countSalt[salt.length + 3] = (byte) count;

            byte[] sha2salt = sha512.digest(countSalt);
            byte[] tmp = eks.hash(sha2pass, sha2salt);
            byte[] out = tmp.clone();
            for (int i = 1; i < rounds; i++) {
                sha2salt = sha512.digest(tmp);
                tmp = eks.hash(sha2pass, sha2salt);
                for (int j = 0; j < out.length; j++) {
                    out[j] ^= tmp[j];
                }
            }
            amt = Math.min(amt, remaining);
            int i;
            for (i = 0; i < amt; i++) {
                int dest = i * stride + (count - 1);
                if (dest >= keyLen) {
                    break;
                }
                key[dest] = out[i];
            }
            remaining -= i;
        }
        Arrays.fill(sha2pass, (byte) 0);
        return key;
    }

    /** Blowfish state with the expensive key schedule bcrypt_hash needs. */
    private static final class Eks {
        private final int[] p = new int[18];
        private final int[][] s = new int[4][256];
        private int pos;

        byte[] hash(byte[] sha2pass, byte[] sha2salt) {
            System.arraycopy(BlowfishCodec.PBOX_INIT, 0, p, 0, 18);
            System.arraycopy(BlowfishCodec.SBOX_INIT_1, 0, s[0], 0, 256);
            System.arraycopy(BlowfishCodec.SBOX_INIT_2, 0, s[1], 0, 256);
            System.arraycopy(BlowfishCodec.SBOX_INIT_3, 0, s[2], 0, 256);
            System.arraycopy(BlowfishCodec.SBOX_INIT_4, 0, s[3], 0, 256);
            expand(sha2salt, sha2pass);
            for (int i = 0; i < 64; i++) {
                expand0(sha2salt);
                expand0(sha2pass);
            }
            int[] cdata = new int[BCRYPT_WORDS];
            pos = 0;
            for (int i = 0; i < BCRYPT_WORDS; i++) {
                cdata[i] = word(MAGIC);
            }
            int[] lr = new int[2];
            for (int i = 0; i < 64; i++) {
                for (int j = 0; j < BCRYPT_WORDS; j += 2) {
                    lr[0] = cdata[j];
                    lr[1] = cdata[j + 1];
                    encipher(lr);
                    cdata[j] = lr[0];
                    cdata[j + 1] = lr[1];
                }
            }
            byte[] out = new byte[BCRYPT_HASHSIZE];
            for (int i = 0; i < BCRYPT_WORDS; i++) {
                out[4 * i + 3] = (byte) (cdata[i] >>> 24);
                out[4 * i + 2] = (byte) (cdata[i] >>> 16);
                out[4 * i + 1] = (byte) (cdata[i] >>> 8);
                out[4 * i] = (byte) cdata[i];
            }
            return out;
        }

        private int word(byte[] data) {
            int w = 0;
            for (int i = 0; i < 4; i++) {
                if (pos >= data.length) {
                    pos = 0;
                }
                w = (w << 8) | (data[pos++] & 0xff);
            }
            return w;
        }

        private void expand(byte[] data, byte[] key) {
            pos = 0;
            for (int i = 0; i < 18; i++) {
                p[i] ^= word(key);
            }
            pos = 0;
            int[] lr = new int[2];
            for (int i = 0; i < 18; i += 2) {
                lr[0] ^= word(data);
                lr[1] ^= word(data);
                encipher(lr);
                p[i] = lr[0];
                p[i + 1] = lr[1];
            }
            for (int[] box : s) {
                for (int k = 0; k < 256; k += 2) {
                    lr[0] ^= word(data);
                    lr[1] ^= word(data);
                    encipher(lr);
                    box[k] = lr[0];
                    box[k + 1] = lr[1];
                }
            }
        }

        private void expand0(byte[] key) {
            pos = 0;
            for (int i = 0; i < 18; i++) {
                p[i] ^= word(key);
            }
            int[] lr = new int[2];
            for (int i = 0; i < 18; i += 2) {
                encipher(lr);
                p[i] = lr[0];
                p[i + 1] = lr[1];
            }
            for (int[] box : s) {
                for (int k = 0; k < 256; k += 2) {
                    encipher(lr);
                    box[k] = lr[0];
                    box[k + 1] = lr[1];
                }
            }
        }

        private int f(int x) {
            return ((s[0][x >>> 24] + s[1][(x >>> 16) & 0xff]) ^ s[2][(x >>> 8) & 0xff]) + s[3][x & 0xff];
        }

        private void encipher(int[] lr) {
            int l = lr[0];
            int r = lr[1];
            l ^= p[0];
            for (int i = 1; i <= 16; i += 2) {
                r ^= f(l) ^ p[i];
                l ^= f(r) ^ p[i + 1];
            }
            r ^= p[17];
            lr[0] = r;
            lr[1] = l;
        }
    }
}
