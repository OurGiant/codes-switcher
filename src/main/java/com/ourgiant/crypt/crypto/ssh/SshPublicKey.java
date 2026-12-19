package com.ourgiant.crypt.crypto.ssh;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.DSAPublicKeySpec;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * An SSH public key in its wire form (the Base64 part of an {@code authorized_keys} line), with
 * what can be read from it: algorithm, size, fingerprints, randomart and, for the common types,
 * the Java key. Unknown key types still get a fingerprint, since that only needs the bytes.
 *
 * @param blob    the wire-encoded key, starting with its type name
 * @param comment the text after the key on its line, or "" (not part of the fingerprint)
 */
public record SshPublicKey(String type, byte[] blob, String comment) {

    public static final String ED25519 = "ssh-ed25519";
    public static final String RSA = "ssh-rsa";
    public static final String DSA = "ssh-dss";
    static final String CERT_SUFFIX = "-cert-v01@openssh.com";

    /** The three ECDSA curves OpenSSH supports. */
    public enum Curve {
        P256("nistp256", "secp256r1", 256), P384("nistp384", "secp384r1", 384), P521("nistp521", "secp521r1", 521);

        public final String sshName;
        final String jcaName;
        public final int bits;

        Curve(String sshName, String jcaName, int bits) {
            this.sshName = sshName;
            this.jcaName = jcaName;
            this.bits = bits;
        }

        public String keyType() {
            return "ecdsa-sha2-" + sshName;
        }

        int fieldBytes() {
            return (bits + 7) / 8;
        }

        ECParameterSpec params() {
            try {
                AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
                p.init(new ECGenParameterSpec(jcaName));
                return p.getParameterSpec(ECParameterSpec.class);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("EC curve " + jcaName + " unavailable", e);
            }
        }

        static Curve bySshName(String name) {
            for (Curve c : values()) {
                if (c.sshName.equals(name)) {
                    return c;
                }
            }
            throw new SshFormatException("Unsupported ECDSA curve: " + name);
        }

        static Curve of(ECParameterSpec spec) {
            int size = spec.getCurve().getField().getFieldSize();
            for (Curve c : values()) {
                if (c.bits == size) {
                    return c;
                }
            }
            throw new SshFormatException("SSH supports only the P-256, P-384 and P-521 curves");
        }
    }

    /** What an OpenSSH certificate ({@code *-cert-v01@openssh.com}) says about itself. */
    public record CertInfo(long serial, boolean hostCert, String keyId, List<String> principals, long validAfter,
                           long validBefore, List<String> criticalOptions, List<String> extensions, SshPublicKey signingKey,
                           byte[] signature) {

        /** {@code validBefore} of all ones means "forever". */
        public boolean neverExpires() {
            return validBefore == -1L;
        }

        public String validity() {
            String from = validAfter == 0 ? "always" : Instant.ofEpochSecond(validAfter).toString();
            String to = neverExpires() ? "forever" : Instant.ofEpochSecond(validBefore).toString();
            return from + " → " + to;
        }
    }

    /** Fields read from the blob. */
    private record Parsed(int bits, PublicKey key, String detail, CertInfo cert) {
    }

    public SshPublicKey {
        comment = comment == null ? "" : comment;
    }

    // ------------------------------------------------------------------ creating

    /** Encodes an RSA, EC (P-256/384/521), Ed25519 or DSA Java public key. */
    public static SshPublicKey of(PublicKey key, String comment) {
        SshWire.Writer w = new SshWire.Writer();
        String type;
        if (key instanceof RSAPublicKey rsa) {
            type = RSA;
            w.string(type).mpint(rsa.getPublicExponent()).mpint(rsa.getModulus());
        } else if (key instanceof ECPublicKey ec) {
            Curve curve = Curve.of(ec.getParams());
            type = curve.keyType();
            w.string(type).string(curve.sshName).string(encodePoint(ec.getW(), curve));
        } else if (key instanceof EdECPublicKey ed && "Ed25519".equalsIgnoreCase(ed.getParams().getName())) {
            type = ED25519;
            w.string(type).string(ed25519Bytes(ed));
        } else if (key instanceof DSAPublicKey dsa) {
            type = DSA;
            w.string(type).mpint(dsa.getParams().getP()).mpint(dsa.getParams().getQ()).mpint(dsa.getParams().getG()).mpint(dsa.getY());
        } else {
            throw new SshFormatException("SSH doesn't support " + key.getAlgorithm() + " keys of this kind");
        }
        return new SshPublicKey(type, w.toByteArray(), comment);
    }

    /** Reads the wire form; the type comes from the blob itself. */
    public static SshPublicKey fromBlob(byte[] blob, String comment) {
        String type = new SshWire.Reader(blob).utf8();
        if (type.isEmpty() || !type.chars().allMatch(ch -> ch > 32 && ch < 127)) {
            throw new SshFormatException("Not an SSH public key");
        }
        SshPublicKey k = new SshPublicKey(type, blob, comment);
        k.parsed();   // validate now so callers get the error here
        return k;
    }

    /**
     * Parses a public key line: {@code type base64 [comment]}, as in a {@code .pub} file. Options
     * or host names in front aren't accepted here; {@link SshKeyList} handles whole files.
     */
    public static SshPublicKey parseLine(String line) {
        String[] parts = line.strip().split("\\s+", 3);
        if (parts.length < 2) {
            throw new SshFormatException("Expected \"key-type base64 [comment]\"");
        }
        byte[] blob;
        try {
            blob = Base64.getDecoder().decode(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new SshFormatException("The key part isn't valid Base64");
        }
        SshPublicKey k = fromBlob(blob, parts.length > 2 ? parts[2].strip() : "");
        if (!k.type.equals(parts[0])) {
            throw new SshFormatException("The line says " + parts[0] + " but the key inside is " + k.type);
        }
        return k;
    }

    // ------------------------------------------------------------------ reading

    /** The key without its certificate wrapper, e.g. "ssh-ed25519" for an Ed25519 certificate. */
    public String baseType() {
        if (type.endsWith(CERT_SUFFIX)) {
            return type.substring(0, type.length() - CERT_SUFFIX.length());
        }
        return type;
    }

    public boolean isCertificate() {
        return type.endsWith(CERT_SUFFIX);
    }

    /** Key size in bits (modulus for RSA/DSA, curve for ECDSA, 256 for Ed25519), or 0 if unknown. */
    public int bits() {
        return parsed().bits;
    }

    /** The Java key, for RSA, ECDSA, Ed25519 and DSA (including inside a certificate). */
    public Optional<PublicKey> javaKey() {
        return Optional.ofNullable(parsed().key);
    }

    public Optional<CertInfo> certificate() {
        return Optional.ofNullable(parsed().cert);
    }

    /** Extra detail, e.g. the application of a FIDO security-key key. */
    public String detail() {
        return parsed().detail;
    }

    /** The name ssh-keygen shows, e.g. "ED25519", "RSA", "ECDSA", "ECDSA-SK", "ED25519-CERT". */
    public String displayType() {
        String base = baseType();
        String name = switch (base) {
            case ED25519 -> "ED25519";
            case RSA -> "RSA";
            case DSA -> "DSA";
            case "sk-ssh-ed25519@openssh.com" -> "ED25519-SK";
            case "sk-ecdsa-sha2-nistp256@openssh.com" -> "ECDSA-SK";
            default -> base.startsWith("ecdsa-sha2-") ? "ECDSA" : base.toUpperCase(Locale.ROOT);
        };
        return isCertificate() ? name + "-CERT" : name;
    }

    /** {@code SHA256:…} as ssh-keygen prints it (unpadded Base64); a certificate has its key's fingerprint. */
    public String sha256Fingerprint() {
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest("SHA-256"));
    }

    /** {@code MD5:aa:bb:…}, the legacy format older servers and tools show. */
    public String md5Fingerprint() {
        return "MD5:" + HexFormat.ofDelimiter(":").formatHex(digest("MD5"));
    }

    /** The line for a {@code .pub} file or {@code authorized_keys}. */
    public String toLine() {
        String line = type + " " + Base64.getEncoder().encodeToString(blob);
        return comment.isBlank() ? line : line + " " + comment;
    }

    /** The RFC 4716 "SSH2" format some commercial SSH servers and PuTTY tools use. */
    public String toRfc4716() {
        StringBuilder sb = new StringBuilder("---- BEGIN SSH2 PUBLIC KEY ----\n");
        if (!comment.isBlank()) {
            String c = comment.replace("\\", "\\\\").replace("\"", "\\\"");
            String header = "Comment: \"" + c + "\"";
            while (header.length() > 72) {
                sb.append(header, 0, 71).append("\\\n");
                header = header.substring(71);
            }
            sb.append(header).append('\n');
        }
        String b64 = Base64.getEncoder().encodeToString(blob);
        for (int i = 0; i < b64.length(); i += 70) {
            sb.append(b64, i, Math.min(b64.length(), i + 70)).append('\n');
        }
        return sb.append("---- END SSH2 PUBLIC KEY ----\n").toString();
    }

    /** The key as a PEM "PUBLIC KEY" (SubjectPublicKeyInfo), for OpenSSL, JWT and certificate tools. */
    public String toPem() {
        PublicKey k = javaKey().orElseThrow(() -> new SshFormatException(displayType() + " keys can't be converted to PEM"));
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(k.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
    }

    /** Things a user should know: deprecated algorithms, short keys, expired certificates. */
    public List<String> warnings() {
        List<String> w = new ArrayList<>();
        String base = baseType();
        if (base.equals(DSA)) {
            w.add("DSA (ssh-dss) is disabled by default since OpenSSH 7.0 and removed in 10.0; replace it with Ed25519.");
        }
        if (base.equals(RSA)) {
            int b = bits();
            if (b < 1024) {
                w.add("RSA key under 1024 bits: OpenSSH refuses it.");
            } else if (b < 2048) {
                w.add("RSA key under 2048 bits is considered weak; use 3072+ or Ed25519.");
            }
        }
        certificate().ifPresent(c -> {
            long now = Instant.now().getEpochSecond();
            if (!c.neverExpires() && Long.compareUnsigned(now, c.validBefore()) >= 0) {
                w.add("Certificate has expired.");
            } else if (Long.compareUnsigned(now, c.validAfter()) < 0) {
                w.add("Certificate is not valid yet.");
            }
            if (c.principals().isEmpty()) {
                w.add("Certificate has no principals, so it's valid for any " + (c.hostCert() ? "host" : "user") + ".");
            }
        });
        return w;
    }

    /**
     * The "visual host key" ssh-keygen draws with {@code -lv}, over the SHA-256 fingerprint: a
     * drunken-bishop walk on a 17×9 board, so two keys can be compared at a glance.
     */
    public String randomArt() {
        final int fx = 17;
        final int fy = 9;
        final String aug = " .o+=*BOX@%&#/^SE";
        final int len = aug.length() - 1;
        int[][] field = new int[fx][fy];
        int x = fx / 2;
        int y = fy / 2;
        for (byte d : digest("SHA-256")) {
            int input = d & 0xff;
            for (int b = 0; b < 4; b++) {
                x += (input & 1) != 0 ? 1 : -1;
                y += (input & 2) != 0 ? 1 : -1;
                x = Math.max(0, Math.min(fx - 1, x));
                y = Math.max(0, Math.min(fy - 1, y));
                if (field[x][y] < len - 2) {
                    field[x][y]++;
                }
                input >>= 2;
            }
        }
        field[fx / 2][fy / 2] = len - 1;
        field[x][y] = len;

        String title = "[" + displayType() + " " + bits() + "]";
        if (title.length() > fx) {
            title = "[" + displayType() + "]";
        }
        if (title.length() > fx) {
            title = title.substring(0, fx);
        }
        StringBuilder sb = new StringBuilder();
        border(sb, title, fx);
        for (int row = 0; row < fy; row++) {
            sb.append('|');
            for (int col = 0; col < fx; col++) {
                sb.append(aug.charAt(Math.min(field[col][row], len)));
            }
            sb.append("|\n");
        }
        border(sb, "[SHA256]", fx);
        return sb.toString();
    }

    private static void border(StringBuilder sb, String label, int width) {
        sb.append('+');
        int pad = (width - label.length()) / 2;
        sb.append("-".repeat(pad)).append(label).append("-".repeat(width - pad - label.length()));
        sb.append("+\n");
    }

    /**
     * The key without its certificate: for a certificate, its type without "-cert-v01" and the key
     * fields. OpenSSH fingerprints a certificate by this, so it matches the plain key's fingerprint.
     */
    public byte[] plainBlob() {
        if (!isCertificate()) {
            return blob.clone();
        }
        SshWire.Reader r = new SshWire.Reader(blob);
        r.string();   // type
        r.string();   // nonce
        int start = r.position();
        try {
            keyFields(baseType(), r);
        } catch (GeneralSecurityException e) {
            throw new SshFormatException("Invalid certificate key: " + e.getMessage(), e);
        }
        byte[] fields = Arrays.copyOfRange(blob, start, r.position());
        return new SshWire.Writer().string(baseType()).raw(fields).toByteArray();
    }

    private byte[] digest(String alg) {
        try {
            return MessageDigest.getInstance(alg).digest(plainBlob());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ parsing

    private Parsed parsed() {
        try {
            SshWire.Reader r = new SshWire.Reader(blob);
            r.string();   // type, already read
            if (isCertificate()) {
                r.string();   // nonce
                Parsed key = keyFields(baseType(), r);
                CertInfo cert = certFields(r);
                return new Parsed(key.bits, key.key, key.detail, cert);
            }
            Parsed p = keyFields(type, r);
            if (p.bits > 0 && r.remaining() != 0) {
                throw new SshFormatException("Unexpected bytes after the key");
            }
            return p;
        } catch (GeneralSecurityException e) {
            throw new SshFormatException("Invalid " + type + " key: " + e.getMessage(), e);
        }
    }

    private static Parsed keyFields(String type, SshWire.Reader r) throws GeneralSecurityException {
        switch (type) {
            case RSA -> {
                BigInteger e = r.mpint();
                BigInteger n = r.mpint();
                if (n.signum() <= 0 || e.signum() <= 0) {
                    throw new SshFormatException("Invalid RSA key");
                }
                return new Parsed(n.bitLength(), KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e)), "", null);
            }
            case ED25519 -> {
                byte[] pk = r.string();
                return new Parsed(256, ed25519Key(pk), "", null);
            }
            case DSA -> {
                BigInteger p = r.mpint();
                BigInteger q = r.mpint();
                BigInteger g = r.mpint();
                BigInteger y = r.mpint();
                PublicKey k = KeyFactory.getInstance("DSA").generatePublic(new DSAPublicKeySpec(y, p, q, g));
                return new Parsed(p.bitLength(), k, "", null);
            }
            case "sk-ssh-ed25519@openssh.com" -> {
                byte[] pk = r.string();
                if (pk.length != 32) {
                    throw new SshFormatException("Ed25519 public keys are 32 bytes");
                }
                return new Parsed(256, null, "FIDO security key, application " + r.utf8(), null);
            }
            case "sk-ecdsa-sha2-nistp256@openssh.com" -> {
                Curve c = Curve.bySshName(r.utf8());
                decodePoint(r.string(), c);
                return new Parsed(c.bits, null, "FIDO security key, application " + r.utf8(), null);
            }
            default -> {
                if (type.startsWith("ecdsa-sha2-")) {
                    Curve c = Curve.bySshName(r.utf8());
                    if (!c.keyType().equals(type)) {
                        throw new SshFormatException("Curve " + c.sshName + " doesn't match key type " + type);
                    }
                    ECPoint w = decodePoint(r.string(), c);
                    return new Parsed(c.bits, KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, c.params())), "", null);
                }
                r.rest();
                return new Parsed(0, null, "Key type not recognised; fingerprint only", null);
            }
        }
    }

    private static CertInfo certFields(SshWire.Reader r) {
        long serial = r.uint64();
        int certType = r.uint32();
        String keyId = r.utf8();
        List<String> principals = new ArrayList<>();
        SshWire.Reader pr = new SshWire.Reader(r.string());
        while (pr.remaining() > 0) {
            principals.add(pr.utf8());
        }
        long after = r.uint64();
        long before = r.uint64();
        List<String> critical = optionNames(r.string());
        List<String> extensions = optionNames(r.string());
        r.string();   // reserved
        SshPublicKey ca = fromBlob(r.string(), "");
        byte[] signature = r.string();
        if (r.remaining() != 0) {
            throw new SshFormatException("Unexpected bytes after the certificate signature");
        }
        return new CertInfo(serial, certType == 2, keyId, List.copyOf(principals), after, before, critical, extensions, ca, signature);
    }

    private static List<String> optionNames(byte[] packed) {
        List<String> names = new ArrayList<>();
        SshWire.Reader r = new SshWire.Reader(packed);
        while (r.remaining() > 0) {
            String name = r.utf8();
            byte[] data = r.string();
            String value = "";
            if (data.length >= 4) {
                try {
                    SshWire.Reader v = new SshWire.Reader(data);
                    value = v.utf8();
                    if (v.remaining() != 0) {
                        value = "";
                    }
                } catch (SshFormatException e) {
                    value = "";   // not a single string; show the name only
                }
            }
            names.add(value.isEmpty() ? name : name + " " + value);
        }
        return List.copyOf(names);
    }

    // ------------------------------------------------------------------ key helpers

    static byte[] encodePoint(ECPoint w, Curve c) {
        int n = c.fieldBytes();
        byte[] out = new byte[1 + 2 * n];
        out[0] = 4;
        copyUnsigned(w.getAffineX(), out, 1, n);
        copyUnsigned(w.getAffineY(), out, 1 + n, n);
        return out;
    }

    static ECPoint decodePoint(byte[] q, Curve c) {
        int n = c.fieldBytes();
        if (q.length != 1 + 2 * n || q[0] != 4) {
            throw new SshFormatException("ECDSA point must be uncompressed (" + (1 + 2 * n) + " bytes for " + c.sshName + ")");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(q, 1, 1 + n));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(q, 1 + n, q.length));
        ECParameterSpec spec = c.params();
        BigInteger p = ((ECFieldFp) spec.getCurve().getField()).getP();
        BigInteger rhs = x.pow(3).add(spec.getCurve().getA().multiply(x)).add(spec.getCurve().getB()).mod(p);
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0 || !y.multiply(y).mod(p).equals(rhs)) {
            throw new SshFormatException("ECDSA point is not on the " + c.sshName + " curve");
        }
        return new ECPoint(x, y);
    }

    private static void copyUnsigned(BigInteger v, byte[] out, int off, int len) {
        byte[] b = v.toByteArray();
        int start = Math.max(0, b.length - len);
        int count = b.length - start;
        System.arraycopy(b, start, out, off + len - count, count);
    }

    /** The 32-byte RFC 8032 encoding: y little-endian, with x's parity in the top bit. */
    static byte[] ed25519Bytes(EdECPublicKey k) {
        EdECPoint pt = k.getPoint();
        byte[] be = pt.getY().toByteArray();
        byte[] out = new byte[32];
        for (int i = 0; i < 32 && i < be.length; i++) {
            out[i] = be[be.length - 1 - i];
        }
        if (pt.isXOdd()) {
            out[31] |= (byte) 0x80;
        }
        return out;
    }

    static PublicKey ed25519Key(byte[] pk) throws GeneralSecurityException {
        if (pk.length != 32) {
            throw new SshFormatException("Ed25519 public keys are 32 bytes");
        }
        boolean xOdd = (pk[31] & 0x80) != 0;
        byte[] be = new byte[32];
        for (int i = 0; i < 32; i++) {
            be[i] = pk[31 - i];
        }
        be[0] &= 0x7f;
        EdECPoint pt = new EdECPoint(xOdd, new BigInteger(1, be));
        return KeyFactory.getInstance("Ed25519").generatePublic(new EdECPublicKeySpec(NamedParameterSpec.ED25519, pt));
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof SshPublicKey k && Arrays.equals(blob, k.blob);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(blob);
    }

    @Override
    public String toString() {
        return displayType() + " " + sha256Fingerprint();
    }
}
