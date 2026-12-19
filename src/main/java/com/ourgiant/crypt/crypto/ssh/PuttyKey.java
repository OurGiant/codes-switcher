package com.ourgiant.crypt.crypto.ssh;

import com.ourgiant.crypt.crypto.Argon2id;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * PuTTY's private key files ({@code .ppk}): reads versions 2 and 3, unencrypted or with a
 * passphrase (version 3: Argon2id + AES-256-CBC + HMAC-SHA-256; version 2: SHA-1 based), and
 * writes either version. Holds RSA, ECDSA and Ed25519 keys.
 */
public final class PuttyKey {

    /** PuTTY's own defaults for a new version 3 key. */
    public static final int DEFAULT_MEMORY_KIB = 8192;
    public static final int DEFAULT_PASSES = 21;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** A decoded .ppk file. */
    public record Decoded(SshPublicKey publicKey, KeyPair keys, String comment, int version, boolean encrypted) {
    }

    private PuttyKey() {
    }

    public static boolean looksLikePpk(String text) {
        return text != null && text.stripLeading().startsWith("PuTTY-User-Key-File-");
    }

    // ------------------------------------------------------------------ reading

    /** The public key, comment and format of a .ppk, which are stored unencrypted. */
    public record Info(SshPublicKey publicKey, int version, String encryption) {
    }

    public static Info info(String text) {
        if (!looksLikePpk(text)) {
            throw new SshFormatException("Not a PuTTY key");
        }
        String[] lines = text.strip().split("\\R");
        int version = lines[0].startsWith("PuTTY-User-Key-File-3:") ? 3 : lines[0].startsWith("PuTTY-User-Key-File-2:") ? 2 : 0;
        String comment = "";
        String encryption = "";
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].startsWith("Comment: ")) {
                comment = lines[i].substring(9);
            } else if (lines[i].startsWith("Encryption: ")) {
                encryption = lines[i].substring(12).strip();
            } else if (lines[i].startsWith("Public-Lines: ")) {
                int n = parseInt(lines[i].substring(14), "Public-Lines");
                StringBuilder b64 = new StringBuilder();
                for (int j = 1; j <= n && i + j < lines.length; j++) {
                    b64.append(lines[i + j].strip());
                }
                try {
                    return new Info(SshPublicKey.fromBlob(Base64.getDecoder().decode(b64.toString()), comment), version, encryption);
                } catch (IllegalArgumentException e) {
                    throw new SshFormatException("Public-Lines aren't valid Base64");
                }
            }
        }
        throw new SshFormatException("The PuTTY key has no Public-Lines");
    }

    /**
     * @throws OpenSshPrivateKey.PassphraseRequiredException if it's encrypted and no passphrase was given
     * @throws OpenSshPrivateKey.WrongPassphraseException    if the passphrase is wrong (or the file was altered)
     */
    public static Decoded decode(String text, char[] passphrase) {
        if (!looksLikePpk(text)) {
            throw new SshFormatException("Not a PuTTY key (expected PuTTY-User-Key-File-2 or -3)");
        }
        Map<String, String> headers = new LinkedHashMap<>();
        byte[] pubBlob = null;
        byte[] privBlob = null;
        String[] lines = text.strip().split("\\R");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(": ");
            if (colon < 0) {
                throw new SshFormatException("Unexpected line " + (i + 1) + " in the PuTTY key");
            }
            String name = line.substring(0, colon);
            String value = line.substring(colon + 2);
            if (name.equals("Public-Lines") || name.equals("Private-Lines")) {
                int n = parseInt(value, name);
                if (i + n >= lines.length) {
                    throw new SshFormatException("The PuTTY key ends early");
                }
                StringBuilder b64 = new StringBuilder();
                for (int j = 1; j <= n; j++) {
                    b64.append(lines[i + j].strip());
                }
                i += n;
                byte[] data;
                try {
                    data = Base64.getDecoder().decode(b64.toString());
                } catch (IllegalArgumentException e) {
                    throw new SshFormatException(name + " aren't valid Base64");
                }
                if (name.equals("Public-Lines")) {
                    pubBlob = data;
                } else {
                    privBlob = data;
                }
            } else {
                headers.put(name, value);
            }
        }
        String first = lines[0];
        int version;
        if (first.startsWith("PuTTY-User-Key-File-3:")) {
            version = 3;
        } else if (first.startsWith("PuTTY-User-Key-File-2:")) {
            version = 2;
        } else {
            throw new SshFormatException("Unsupported PuTTY key version (this reads versions 2 and 3; re-save it in a newer PuTTYgen)");
        }
        String algorithm = headers.get("PuTTY-User-Key-File-" + version);
        String encryption = headers.getOrDefault("Encryption", "");
        String comment = headers.getOrDefault("Comment", "");
        String mac = headers.get("Private-MAC");
        if (algorithm == null || pubBlob == null || privBlob == null || mac == null) {
            throw new SshFormatException("The PuTTY key is missing a required field");
        }
        boolean encrypted = switch (encryption) {
            case "none" -> false;
            case "aes256-cbc" -> true;
            default -> throw new SshFormatException("Unsupported PuTTY key encryption: " + encryption);
        };
        if (encrypted && (passphrase == null || passphrase.length == 0)) {
            throw new OpenSshPrivateKey.PassphraseRequiredException();
        }

        byte[] pw = encrypted ? utf8(passphrase) : new byte[0];
        byte[] cipherKey;
        byte[] iv;
        byte[] macKey;
        try {
            if (version == 3) {
                if (encrypted) {
                    String kdf = headers.getOrDefault("Key-Derivation", "");
                    if (!kdf.equals("Argon2id")) {
                        throw new SshFormatException("Unsupported key derivation " + kdf + " (this reads Argon2id, PuTTY's default)");
                    }
                    int memory = parseInt(headers.getOrDefault("Argon2-Memory", ""), "Argon2-Memory");
                    int passes = parseInt(headers.getOrDefault("Argon2-Passes", ""), "Argon2-Passes");
                    int lanes = parseInt(headers.getOrDefault("Argon2-Parallelism", ""), "Argon2-Parallelism");
                    if (memory > 1024 * 1024 || passes > 1000 || lanes > 64) {
                        throw new SshFormatException("Unreasonable Argon2 parameters in the PuTTY key");
                    }
                    byte[] salt = hex(headers.getOrDefault("Argon2-Salt", ""));
                    byte[] k = Argon2id.hash(pw, salt, new byte[0], new byte[0], memory, passes, lanes, 80);
                    cipherKey = Arrays.copyOfRange(k, 0, 32);
                    iv = Arrays.copyOfRange(k, 32, 48);
                    macKey = Arrays.copyOfRange(k, 48, 80);
                    Arrays.fill(k, (byte) 0);
                } else {
                    cipherKey = null;
                    iv = null;
                    macKey = new byte[0];
                }
            } else {
                cipherKey = encrypted ? v2CipherKey(pw) : null;
                iv = new byte[16];
                macKey = v2MacKey(pw);
            }
        } finally {
            Arrays.fill(pw, (byte) 0);
        }

        byte[] plain = privBlob;
        try {
            if (encrypted) {
                if (privBlob.length % 16 != 0) {
                    throw new SshFormatException("Encrypted private part has the wrong length");
                }
                Cipher c = Cipher.getInstance("AES/CBC/NoPadding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cipherKey, "AES"), new IvParameterSpec(iv));
                plain = c.doFinal(privBlob);
            }
            byte[] expected = mac(version, macKey, algorithm, encryption, comment, pubBlob, plain);
            byte[] actual;
            try {
                actual = HexFormat.of().parseHex(mac.strip());
            } catch (IllegalArgumentException e) {
                throw new SshFormatException("Private-MAC isn't hex");
            }
            if (!MessageDigest.isEqual(expected, actual)) {
                if (encrypted) {
                    throw new OpenSshPrivateKey.WrongPassphraseException();
                }
                throw new SshFormatException("The PuTTY key's MAC doesn't match: the file was altered or damaged");
            }
            SshPublicKey pub = SshPublicKey.fromBlob(pubBlob, comment);
            if (!pub.type().equals(algorithm)) {
                throw new SshFormatException("The header says " + algorithm + " but the key is " + pub.type());
            }
            return new Decoded(pub, privateKey(pub, plain), comment, version, encrypted);
        } catch (GeneralSecurityException e) {
            throw new SshFormatException("Couldn't read the PuTTY key: " + e.getMessage(), e);
        } finally {
            if (cipherKey != null) {
                Arrays.fill(cipherKey, (byte) 0);
            }
            if (encrypted) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    private static KeyPair privateKey(SshPublicKey pub, byte[] priv) throws GeneralSecurityException {
        PublicKey publicKey = pub.javaKey().orElseThrow(() -> new SshFormatException("Unsupported PuTTY key type " + pub.type()));
        SshWire.Reader r = new SshWire.Reader(priv);
        PrivateKey k;
        switch (pub.type()) {
            case SshPublicKey.RSA -> {
                RSAPublicKey rsa = (RSAPublicKey) publicKey;
                BigInteger d = r.mpint();
                BigInteger p = r.mpint();
                BigInteger q = r.mpint();
                BigInteger iqmp = r.mpint();
                if (!p.multiply(q).equals(rsa.getModulus())) {
                    throw new SshFormatException("Corrupt RSA key (p·q ≠ n)");
                }
                k = KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateCrtKeySpec(rsa.getModulus(), rsa.getPublicExponent(), d,
                        p, q, d.mod(p.subtract(BigInteger.ONE)), d.mod(q.subtract(BigInteger.ONE)), iqmp));
            }
            case SshPublicKey.ED25519 -> {
                byte[] seed = r.string();
                if (seed.length != 32) {
                    throw new SshFormatException("Corrupt Ed25519 key");
                }
                k = KeyFactory.getInstance("Ed25519").generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed));
                Arrays.fill(seed, (byte) 0);
            }
            default -> {
                if (!pub.type().startsWith("ecdsa-sha2-")) {
                    throw new SshFormatException("Unsupported PuTTY key type " + pub.type());
                }
                SshPublicKey.Curve c = SshPublicKey.Curve.of(((java.security.interfaces.ECPublicKey) publicKey).getParams());
                k = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(r.mpint(), c.params()));
            }
        }
        return new KeyPair(publicKey, k);
    }

    // ------------------------------------------------------------------ writing

    /** Writes a .ppk; {@code version} 3 (PuTTY 0.75+) or 2 (older PuTTY and tools). No passphrase if it's null or empty. */
    public static String encode(KeyPair keys, String comment, char[] passphrase, int version) throws GeneralSecurityException {
        return encode(keys, comment, passphrase, version, DEFAULT_MEMORY_KIB, DEFAULT_PASSES);
    }

    static String encode(KeyPair keys, String comment, char[] passphrase, int version, int memoryKiB, int passes)
            throws GeneralSecurityException {
        if (version != 2 && version != 3) {
            throw new IllegalArgumentException("PuTTY key version must be 2 or 3");
        }
        String c = comment == null ? "" : comment.replace("\n", " ").replace("\r", " ");
        SshPublicKey pub = SshPublicKey.of(keys.getPublic(), c);
        byte[] plain = privateBlob(keys.getPrivate());
        boolean encrypt = passphrase != null && passphrase.length > 0;
        String encryption = encrypt ? "aes256-cbc" : "none";
        if (encrypt) {
            int padded = (plain.length + 15) / 16 * 16;
            byte[] p = Arrays.copyOf(plain, padded);
            byte[] pad = new byte[padded - plain.length];
            RANDOM.nextBytes(pad);
            System.arraycopy(pad, 0, p, plain.length, pad.length);
            Arrays.fill(plain, (byte) 0);
            plain = p;
        }

        byte[] pw = encrypt ? utf8(passphrase) : new byte[0];
        StringBuilder sb = new StringBuilder("PuTTY-User-Key-File-").append(version).append(": ").append(pub.type()).append('\n');
        sb.append("Encryption: ").append(encryption).append('\n');
        sb.append("Comment: ").append(c).append('\n');
        lines(sb, "Public-Lines", pub.blob());

        byte[] cipherKey = null;
        byte[] iv = new byte[16];
        byte[] macKey;
        if (version == 3) {
            if (encrypt) {
                byte[] salt = new byte[16];
                RANDOM.nextBytes(salt);
                byte[] k = Argon2id.hash(pw, salt, new byte[0], new byte[0], memoryKiB, passes, 1, 80);
                cipherKey = Arrays.copyOfRange(k, 0, 32);
                iv = Arrays.copyOfRange(k, 32, 48);
                macKey = Arrays.copyOfRange(k, 48, 80);
                Arrays.fill(k, (byte) 0);
                sb.append("Key-Derivation: Argon2id\n");
                sb.append("Argon2-Memory: ").append(memoryKiB).append('\n');
                sb.append("Argon2-Passes: ").append(passes).append('\n');
                sb.append("Argon2-Parallelism: 1\n");
                sb.append("Argon2-Salt: ").append(HexFormat.of().formatHex(salt)).append('\n');
            } else {
                macKey = new byte[0];
            }
        } else {
            cipherKey = encrypt ? v2CipherKey(pw) : null;
            macKey = v2MacKey(pw);
        }
        Arrays.fill(pw, (byte) 0);

        byte[] mac = mac(version, macKey, pub.type(), encryption, c, pub.blob(), plain);
        byte[] stored = plain;
        if (encrypt) {
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cipherKey, "AES"), new IvParameterSpec(iv));
            stored = cipher.doFinal(plain);
            Arrays.fill(cipherKey, (byte) 0);
            Arrays.fill(plain, (byte) 0);
        }
        lines(sb, "Private-Lines", stored);
        sb.append("Private-MAC: ").append(HexFormat.of().formatHex(mac)).append('\n');
        return sb.toString();
    }

    private static byte[] privateBlob(PrivateKey k) {
        SshWire.Writer w = new SshWire.Writer();
        if (k instanceof RSAPrivateCrtKey rsa) {
            w.mpint(rsa.getPrivateExponent()).mpint(rsa.getPrimeP()).mpint(rsa.getPrimeQ()).mpint(rsa.getCrtCoefficient());
        } else if (k instanceof ECPrivateKey ec) {
            w.mpint(ec.getS());
        } else if (k instanceof EdECPrivateKey ed) {
            byte[] seed = ed.getBytes().orElseThrow(() -> new SshFormatException("Ed25519 private key bytes unavailable"));
            w.string(seed);
            Arrays.fill(seed, (byte) 0);
        } else {
            throw new SshFormatException("PuTTY keys can't hold " + k.getAlgorithm() + " keys here");
        }
        return w.toByteArray();
    }

    private static void lines(StringBuilder sb, String name, byte[] data) {
        String b64 = Base64.getEncoder().encodeToString(data);
        int n = (b64.length() + 63) / 64;
        sb.append(name).append(": ").append(n).append('\n');
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        }
    }

    // ------------------------------------------------------------------ crypto helpers

    private static byte[] mac(int version, byte[] key, String algorithm, String encryption, String comment, byte[] pub, byte[] priv)
            throws GeneralSecurityException {
        byte[] data = new SshWire.Writer().string(algorithm).string(encryption).string(comment).string(pub).string(priv).toByteArray();
        String alg = version == 3 ? "HmacSHA256" : "HmacSHA1";
        Mac m = Mac.getInstance(alg);
        // An empty HMAC key is the same as one zero byte (keys are zero-padded to the block size),
        // and Java refuses empty keys.
        m.init(new SecretKeySpec(key.length == 0 ? new byte[1] : key, alg));
        byte[] out = m.doFinal(data);
        Arrays.fill(data, (byte) 0);
        return out;
    }

    private static byte[] v2CipherKey(byte[] pw) {
        MessageDigest sha1;
        try {
            sha1 = MessageDigest.getInstance("SHA-1");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        byte[] key = new byte[32];
        for (int i = 0; i < 2; i++) {
            sha1.update(new byte[]{0, 0, 0, (byte) i});
            sha1.update(pw);
            System.arraycopy(sha1.digest(), 0, key, 20 * i, i == 0 ? 20 : 12);
        }
        return key;
    }

    private static byte[] v2MacKey(byte[] pw) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update("putty-private-key-file-mac-key".getBytes(StandardCharsets.US_ASCII));
            sha1.update(pw);
            return sha1.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int parseInt(String v, String name) {
        try {
            int n = Integer.parseInt(v.strip());
            if (n < 0) {
                throw new NumberFormatException();
            }
            return n;
        } catch (NumberFormatException e) {
            throw new SshFormatException(name + " isn't a valid number");
        }
    }

    private static byte[] hex(String s) {
        try {
            return HexFormat.of().parseHex(s.strip());
        } catch (IllegalArgumentException e) {
            throw new SshFormatException("Argon2-Salt isn't hex");
        }
    }

    private static byte[] utf8(char[] chars) {
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] out = Arrays.copyOfRange(bb.array(), bb.position(), bb.limit());
        Arrays.fill(bb.array(), (byte) 0);
        return out;
    }
}
