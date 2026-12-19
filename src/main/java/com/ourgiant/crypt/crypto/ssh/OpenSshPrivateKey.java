package com.ourgiant.crypt.crypto.ssh;

import com.ourgiant.crypt.crypto.BcryptPbkdf;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * The {@code openssh-key-v1} private key format ssh-keygen writes by default
 * ("-----BEGIN OPENSSH PRIVATE KEY-----"), unencrypted or protected with a passphrase the way
 * ssh-keygen does it: bcrypt_pbkdf (16 rounds) and aes256-ctr.
 */
public final class OpenSshPrivateKey {

    public static final String BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----";
    public static final String END = "-----END OPENSSH PRIVATE KEY-----";
    private static final byte[] MAGIC = "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);
    /** ssh-keygen's default; each round costs about as much as a full bcrypt hash. */
    public static final int DEFAULT_ROUNDS = 16;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** A key file that needs a passphrase and none was given. */
    public static final class PassphraseRequiredException extends SshFormatException {
        public PassphraseRequiredException() {
            super("This key is protected with a passphrase.");
        }
    }

    /** The passphrase didn't decrypt the key. */
    public static final class WrongPassphraseException extends SshFormatException {
        public WrongPassphraseException() {
            super("Wrong passphrase.");
        }
    }

    /** A decoded key file. {@code keys} is null for key types Java can't hold (e.g. FIDO keys). */
    public record Decoded(SshPublicKey publicKey, KeyPair keys, String comment, boolean encrypted, String cipher) {
    }

    private OpenSshPrivateKey() {
    }

    // ------------------------------------------------------------------ writing

    /**
     * @param passphrase null or empty for an unencrypted key; otherwise used (UTF-8) and not kept
     */
    public static String encode(KeyPair keys, String comment, char[] passphrase) throws GeneralSecurityException {
        return encode(keys, comment, passphrase, DEFAULT_ROUNDS);
    }

    static String encode(KeyPair keys, String comment, char[] passphrase, int rounds) throws GeneralSecurityException {
        String c = comment == null ? "" : comment;
        SshPublicKey pub = SshPublicKey.of(keys.getPublic(), c);
        boolean encrypt = passphrase != null && passphrase.length > 0;
        int block = encrypt ? 16 : 8;

        SshWire.Writer priv = new SshWire.Writer();
        int check = RANDOM.nextInt();
        priv.uint32(check).uint32(check);
        writePrivateFields(priv, pub, keys);
        priv.string(c);
        for (int pad = 1; priv.size() % block != 0; pad++) {
            priv.raw(new byte[]{(byte) pad});
        }
        byte[] plain = priv.toByteArray();

        SshWire.Writer out = new SshWire.Writer().raw(MAGIC);
        byte[] section;
        if (encrypt) {
            byte[] salt = new byte[16];
            RANDOM.nextBytes(salt);
            byte[] pw = utf8(passphrase);
            byte[] keyIv = BcryptPbkdf.derive(pw, salt, 48, rounds);
            Arrays.fill(pw, (byte) 0);
            section = aesCtr(Cipher.ENCRYPT_MODE, keyIv, 32, plain);
            Arrays.fill(keyIv, (byte) 0);
            out.string("aes256-ctr").string("bcrypt").string(new SshWire.Writer().string(salt).uint32(rounds).toByteArray());
        } else {
            section = plain;
            out.string("none").string("none").string(new byte[0]);
        }
        out.uint32(1).string(pub.blob()).string(section);
        Arrays.fill(plain, (byte) 0);

        String b64 = Base64.getEncoder().encodeToString(out.toByteArray());
        StringBuilder sb = new StringBuilder(BEGIN).append('\n');
        for (int i = 0; i < b64.length(); i += 70) {
            sb.append(b64, i, Math.min(b64.length(), i + 70)).append('\n');
        }
        return sb.append(END).append('\n').toString();
    }

    private static void writePrivateFields(SshWire.Writer w, SshPublicKey pub, KeyPair keys) {
        PrivateKey k = keys.getPrivate();
        w.string(pub.type());
        if (k instanceof RSAPrivateCrtKey rsa) {
            w.mpint(rsa.getModulus()).mpint(rsa.getPublicExponent()).mpint(rsa.getPrivateExponent())
                    .mpint(rsa.getCrtCoefficient()).mpint(rsa.getPrimeP()).mpint(rsa.getPrimeQ());
        } else if (k instanceof ECPrivateKey ec) {
            SshPublicKey.Curve curve = SshPublicKey.Curve.of(ec.getParams());
            w.string(curve.sshName).string(SshPublicKey.encodePoint(((ECPublicKey) keys.getPublic()).getW(), curve)).mpint(ec.getS());
        } else if (k instanceof EdECPrivateKey ed) {
            byte[] seed = ed.getBytes().orElseThrow(() -> new SshFormatException("Ed25519 private key bytes unavailable"));
            byte[] pk = publicBytes(pub);
            byte[] both = new byte[64];
            System.arraycopy(seed, 0, both, 0, 32);
            System.arraycopy(pk, 0, both, 32, 32);
            w.string(pk).string(both);
            Arrays.fill(both, (byte) 0);
            Arrays.fill(seed, (byte) 0);
        } else {
            throw new SshFormatException("Can't write " + k.getAlgorithm() + " private keys in OpenSSH format");
        }
    }

    private static byte[] publicBytes(SshPublicKey pub) {
        SshWire.Reader r = new SshWire.Reader(pub.blob());
        r.string();
        return r.string();
    }

    // ------------------------------------------------------------------ reading

    /** True if the text looks like an OpenSSH private key file. */
    public static boolean looksLikeKey(String text) {
        return text != null && text.contains(BEGIN);
    }

    /** The cipher protecting the key: "none" when it has no passphrase, otherwise e.g. "aes256-ctr". */
    public static String cipherName(String pem) {
        return header(pem).utf8();
    }

    /** Reads the public key without needing the passphrase; the comment is only available for unencrypted keys. */
    public static SshPublicKey publicKeyOf(String pem) {
        SshWire.Reader r = header(pem);
        String cipher = r.utf8();
        r.utf8();
        r.string();
        if (r.uint32() != 1) {
            throw new SshFormatException("Files holding several keys aren't supported");
        }
        SshPublicKey pub = SshPublicKey.fromBlob(r.string(), "");
        if (cipher.equals("none")) {
            // The comment is only inside the private section.
            return decode(pem, null).publicKey();
        }
        return pub;
    }

    /**
     * Decodes the file, decrypting it if needed.
     *
     * @throws PassphraseRequiredException if it's encrypted and {@code passphrase} is null or empty
     * @throws WrongPassphraseException    if the passphrase doesn't decrypt it
     */
    public static Decoded decode(String pem, char[] passphrase) {
        SshWire.Reader r = header(pem);
        String cipher = r.utf8();
        String kdf = r.utf8();
        byte[] kdfOptions = r.string();
        if (r.uint32() != 1) {
            throw new SshFormatException("Files holding several keys aren't supported");
        }
        byte[] pubBlob = r.string();
        byte[] section = r.string();

        boolean encrypted = !cipher.equals("none");
        byte[] plain;
        if (encrypted) {
            if (!kdf.equals("bcrypt")) {
                throw new SshFormatException("Unsupported key derivation: " + kdf);
            }
            int keyLen = switch (cipher) {
                case "aes128-ctr", "aes128-cbc" -> 16;
                case "aes192-ctr", "aes192-cbc" -> 24;
                case "aes256-ctr", "aes256-cbc" -> 32;
                default -> throw new SshFormatException("Unsupported cipher " + cipher
                        + " (supported: aes128/192/256-ctr and -cbc)");
            };
            if (passphrase == null || passphrase.length == 0) {
                throw new PassphraseRequiredException();
            }
            if (section.length % 16 != 0) {
                throw new SshFormatException("Encrypted section has the wrong length");
            }
            SshWire.Reader opts = new SshWire.Reader(kdfOptions);
            byte[] salt = opts.string();
            int rounds = opts.uint32();
            if (rounds < 1 || rounds > 1 << 16) {
                throw new SshFormatException("Unreasonable bcrypt round count: " + rounds);
            }
            byte[] pw = utf8(passphrase);
            byte[] keyIv = BcryptPbkdf.derive(pw, salt, keyLen + 16, rounds);
            Arrays.fill(pw, (byte) 0);
            try {
                plain = cipher.endsWith("-ctr") ? aesCtr(Cipher.DECRYPT_MODE, keyIv, keyLen, section) : aesCbc(keyIv, keyLen, section);
            } catch (GeneralSecurityException e) {
                throw new SshFormatException("Couldn't decrypt: " + e.getMessage(), e);
            } finally {
                Arrays.fill(keyIv, (byte) 0);
            }
        } else {
            plain = section;
        }

        try {
            SshWire.Reader p = new SshWire.Reader(plain);
            int c1 = p.uint32();
            int c2 = p.uint32();
            if (c1 != c2) {
                if (encrypted) {
                    throw new WrongPassphraseException();
                }
                throw new SshFormatException("Corrupt key (check values differ)");
            }
            String type = p.utf8();
            SshPublicKey pub = SshPublicKey.fromBlob(pubBlob, "");
            if (!type.equals(pub.type())) {
                throw new SshFormatException("Private key type " + type + " doesn't match public key " + pub.type());
            }
            KeyPair keys = readPrivateFields(type, p, pub);
            String comment = p.utf8();
            for (int i = 1; p.remaining() > 0; i++) {
                if ((p.bytes(1)[0] & 0xff) != (i & 0xff)) {
                    throw new SshFormatException("Corrupt key (bad padding)");
                }
            }
            return new Decoded(new SshPublicKey(pub.type(), pub.blob(), comment), keys, comment, encrypted, cipher);
        } catch (GeneralSecurityException e) {
            throw new SshFormatException("Invalid private key: " + e.getMessage(), e);
        } finally {
            if (encrypted) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    private static KeyPair readPrivateFields(String type, SshWire.Reader p, SshPublicKey pub) throws GeneralSecurityException {
        PublicKey publicKey = pub.javaKey().orElse(null);
        switch (type) {
            case SshPublicKey.RSA -> {
                BigInteger n = p.mpint();
                BigInteger e = p.mpint();
                BigInteger d = p.mpint();
                BigInteger iqmp = p.mpint();
                BigInteger pp = p.mpint();
                BigInteger q = p.mpint();
                if (!pp.multiply(q).equals(n)) {
                    throw new SshFormatException("Corrupt RSA key (p·q ≠ n)");
                }
                RSAPrivateCrtKeySpec spec = new RSAPrivateCrtKeySpec(n, e, d, pp, q,
                        d.mod(pp.subtract(BigInteger.ONE)), d.mod(q.subtract(BigInteger.ONE)), iqmp);
                return new KeyPair(publicKey, KeyFactory.getInstance("RSA").generatePrivate(spec));
            }
            case SshPublicKey.ED25519 -> {
                byte[] pk = p.string();
                byte[] both = p.string();
                if (both.length != 64 || !Arrays.equals(pk, Arrays.copyOfRange(both, 32, 64))) {
                    throw new SshFormatException("Corrupt Ed25519 key");
                }
                byte[] seed = Arrays.copyOf(both, 32);
                PrivateKey k = KeyFactory.getInstance("Ed25519").generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed));
                Arrays.fill(seed, (byte) 0);
                Arrays.fill(both, (byte) 0);
                return new KeyPair(publicKey, k);
            }
            default -> {
                if (type.startsWith("ecdsa-sha2-")) {
                    SshPublicKey.Curve curve = SshPublicKey.Curve.bySshName(p.utf8());
                    p.string();   // Q, same as the public key
                    BigInteger s = p.mpint();
                    PrivateKey k = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(s, curve.params()));
                    return new KeyPair(publicKey, k);
                }
                if (type.startsWith("sk-")) {
                    return skipSecurityKey(type, p);
                }
                throw new SshFormatException("Unsupported private key type: " + type);
            }
        }
    }

    /** FIDO keys hold a key handle, not a usable private key; skip the fields so the comment can be read. */
    private static KeyPair skipSecurityKey(String type, SshWire.Reader p) {
        if (type.startsWith("sk-ecdsa")) {
            p.string();   // curve
        }
        p.string();       // public key
        p.string();       // application
        p.bytes(1);       // flags
        p.string();       // key handle
        p.string();       // reserved
        return null;
    }

    private static SshWire.Reader header(String pem) {
        if (!looksLikeKey(pem)) {
            throw new SshFormatException("Not an OpenSSH private key (expected " + BEGIN + ")");
        }
        int start = pem.indexOf(BEGIN) + BEGIN.length();
        int end = pem.indexOf(END, start);
        if (end < 0) {
            throw new SshFormatException("Missing " + END);
        }
        byte[] data;
        try {
            data = Base64.getMimeDecoder().decode(pem.substring(start, end));
        } catch (IllegalArgumentException e) {
            throw new SshFormatException("Key body isn't valid Base64");
        }
        if (data.length < MAGIC.length || !Arrays.equals(Arrays.copyOf(data, MAGIC.length), MAGIC)) {
            throw new SshFormatException("Not an openssh-key-v1 file");
        }
        SshWire.Reader r = new SshWire.Reader(data);
        r.bytes(MAGIC.length);
        return r;
    }

    private static byte[] aesCtr(int mode, byte[] keyIv, int keyLen, byte[] data) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(mode, new SecretKeySpec(keyIv, 0, keyLen, "AES"), new IvParameterSpec(keyIv, keyLen, 16));
        return c.doFinal(data);
    }

    private static byte[] aesCbc(byte[] keyIv, int keyLen, byte[] data) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/CBC/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyIv, 0, keyLen, "AES"), new IvParameterSpec(keyIv, keyLen, 16));
        return c.doFinal(data);
    }

    private static byte[] utf8(char[] chars) {
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] out = Arrays.copyOfRange(bb.array(), bb.position(), bb.limit());
        Arrays.fill(bb.array(), (byte) 0);
        return out;
    }
}
