package com.ourgiant.crypt.crypto.ssh;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Signs OpenSSH certificates with a CA key, as {@code ssh-keygen -s} does, and checks a
 * certificate's signature. A certificate binds a public key to a key ID, principals (user or
 * host names) and a validity interval, so servers can trust one CA key instead of every user key.
 */
public final class SshCertificates {

    /** "Valid forever" in the certificate's unsigned 64-bit time field. */
    public static final long FOREVER = -1L;

    /** What ssh-keygen gives a user certificate unless told otherwise. */
    public static final List<String> DEFAULT_USER_EXTENSIONS = List.of("permit-X11-forwarding", "permit-agent-forwarding",
            "permit-port-forwarding", "permit-pty", "permit-user-rc");

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * @param criticalOptions name → value, e.g. force-command → /usr/bin/backup; ignored for host certificates
     * @param extensions      extension names (they carry no value); ignored for host certificates
     */
    public record Request(SshPublicKey subject, boolean host, String keyId, List<String> principals, long validAfter,
                          long validBefore, long serial, Map<String, String> criticalOptions, List<String> extensions) {
    }

    /** A parsed validity interval, in seconds since the epoch ({@link #FOREVER} for no end). */
    public record Validity(long from, long to) {
    }

    private SshCertificates() {
    }

    // ------------------------------------------------------------------ signing

    public static SshPublicKey sign(Request req, KeyPair ca, String comment) throws GeneralSecurityException {
        SshPublicKey subject = req.subject();
        if (subject.isCertificate()) {
            throw new SshFormatException("That's already a certificate; sign the plain public key instead");
        }
        if (req.keyId() == null || req.keyId().isBlank()) {
            throw new SshFormatException("A key ID is required (it appears in the server's logs)");
        }
        if (Long.compareUnsigned(req.validAfter(), req.validBefore()) >= 0) {
            throw new SshFormatException("The validity interval ends before it starts");
        }
        SshPublicKey caPub = SshPublicKey.of(ca.getPublic(), "");
        String certType = certType(subject.type());

        SshWire.Reader keyFields = new SshWire.Reader(subject.blob());
        keyFields.string();   // the type; the cert type replaces it
        byte[] nonce = new byte[32];
        RANDOM.nextBytes(nonce);

        SshWire.Writer principals = new SshWire.Writer();
        for (String p : req.principals()) {
            if (!p.isBlank()) {
                principals.string(p.strip());
            }
        }
        Map<String, String> critical = req.host() ? Map.of() : req.criticalOptions();
        List<String> extensions = req.host() ? List.of() : req.extensions();

        SshWire.Writer w = new SshWire.Writer()
                .string(certType)
                .string(nonce)
                .raw(keyFields.rest())
                .raw(uint64(req.serial()))
                .uint32(req.host() ? 2 : 1)
                .string(req.keyId().strip())
                .string(principals.toByteArray())
                .raw(uint64(req.validAfter()))
                .raw(uint64(req.validBefore()))
                .string(options(critical))
                .string(options(flagMap(extensions)))
                .string(new byte[0])
                .string(caPub.blob());
        byte[] toSign = w.toByteArray();
        w.string(signature(ca, toSign));
        return SshPublicKey.fromBlob(w.toByteArray(), comment == null ? subject.comment() : comment);
    }

    /** {@code ssh-ed25519} → {@code ssh-ed25519-cert-v01@openssh.com}; FIDO types drop their own {@code @openssh.com}. */
    static String certType(String keyType) {
        String base = keyType.endsWith("@openssh.com") ? keyType.substring(0, keyType.length() - "@openssh.com".length()) : keyType;
        if (!keyType.equals(SshPublicKey.ED25519) && !keyType.equals(SshPublicKey.RSA) && !keyType.startsWith("ecdsa-sha2-")
                && !keyType.startsWith("sk-")) {
            throw new SshFormatException("Can't make a certificate for " + keyType + " keys");
        }
        return base + SshPublicKey.CERT_SUFFIX;
    }

    private static Map<String, String> flagMap(List<String> names) {
        Map<String, String> m = new TreeMap<>();
        for (String n : names) {
            m.put(n, null);
        }
        return m;
    }

    /** Options sorted by name, as OpenSSH requires; a value is wrapped in its own string, a flag has empty data. */
    private static byte[] options(Map<String, String> opts) {
        SshWire.Writer w = new SshWire.Writer();
        for (Map.Entry<String, String> e : new TreeMap<>(opts).entrySet()) {
            w.string(e.getKey());
            w.string(e.getValue() == null ? new byte[0] : new SshWire.Writer().string(e.getValue()).toByteArray());
        }
        return w.toByteArray();
    }

    private static byte[] uint64(long v) {
        return new SshWire.Writer().uint32((int) (v >>> 32)).uint32((int) v).toByteArray();
    }

    /** An SSH signature (string algorithm, string blob) over {@code data}. RSA keys use rsa-sha2-512. */
    static byte[] signature(KeyPair ca, byte[] data) throws GeneralSecurityException {
        PrivateKey k = ca.getPrivate();
        String alg;
        byte[] blob;
        if (k instanceof EdECPrivateKey) {
            alg = SshPublicKey.ED25519;
            blob = sign("Ed25519", k, data);
        } else if (k instanceof ECPrivateKey ec) {
            SshPublicKey.Curve c = SshPublicKey.Curve.of(ec.getParams());
            alg = c.keyType();
            byte[] raw = sign(ecdsaHash(c) + "withECDSAinP1363Format", k, data);
            int n = raw.length / 2;
            blob = new SshWire.Writer().mpint(new BigInteger(1, Arrays.copyOfRange(raw, 0, n)))
                    .mpint(new BigInteger(1, Arrays.copyOfRange(raw, n, raw.length))).toByteArray();
        } else if (k instanceof RSAPrivateKey) {
            alg = "rsa-sha2-512";
            blob = sign("SHA512withRSA", k, data);
        } else {
            throw new SshFormatException("Can't sign with " + k.getAlgorithm() + " keys");
        }
        return new SshWire.Writer().string(alg).string(blob).toByteArray();
    }

    private static byte[] sign(String alg, PrivateKey k, byte[] data) throws GeneralSecurityException {
        Signature s = Signature.getInstance(alg);
        s.initSign(k);
        s.update(data);
        return s.sign();
    }

    private static String ecdsaHash(SshPublicKey.Curve c) {
        return switch (c) {
            case P256 -> "SHA256";
            case P384 -> "SHA384";
            case P521 -> "SHA512";
        };
    }

    // ------------------------------------------------------------------ verifying

    /** The certificate's signature algorithm, e.g. "ssh-ed25519" or "rsa-sha2-512". */
    public static String signatureAlgorithm(SshPublicKey cert) {
        SshPublicKey.CertInfo info = cert.certificate().orElseThrow(() -> new SshFormatException("Not a certificate"));
        return new SshWire.Reader(info.signature()).utf8();
    }

    /** True if the CA key named in the certificate signed it. */
    public static boolean verify(SshPublicKey cert) {
        SshPublicKey.CertInfo info = cert.certificate().orElseThrow(() -> new SshFormatException("Not a certificate"));
        PublicKey caKey = info.signingKey().javaKey().orElse(null);
        if (caKey == null) {
            return false;
        }
        byte[] blob = cert.blob();
        byte[] signed = Arrays.copyOf(blob, blob.length - 4 - info.signature().length);
        try {
            SshWire.Reader r = new SshWire.Reader(info.signature());
            String alg = r.utf8();
            byte[] sig = r.string();
            String jca;
            byte[] toVerify = sig;
            switch (alg) {
                case SshPublicKey.ED25519 -> jca = "Ed25519";
                case "rsa-sha2-512" -> jca = "SHA512withRSA";
                case "rsa-sha2-256" -> jca = "SHA256withRSA";
                case SshPublicKey.RSA -> jca = "SHA1withRSA";
                default -> {
                    if (!alg.startsWith("ecdsa-sha2-") || !(caKey instanceof ECPublicKey ec)) {
                        return false;
                    }
                    SshPublicKey.Curve c = SshPublicKey.Curve.of(ec.getParams());
                    if (!c.keyType().equals(alg)) {
                        return false;
                    }
                    jca = ecdsaHash(c) + "withECDSAinP1363Format";
                    SshWire.Reader rs = new SshWire.Reader(sig);
                    toVerify = new byte[2 * c.fieldBytes()];
                    fixed(rs.mpint(), toVerify, 0, c.fieldBytes());
                    fixed(rs.mpint(), toVerify, c.fieldBytes(), c.fieldBytes());
                }
            }
            if (alg.startsWith("rsa-sha2-") || alg.equals(SshPublicKey.RSA)) {
                if (!(caKey instanceof RSAPublicKey)) {
                    return false;
                }
            }
            Signature v = Signature.getInstance(jca);
            v.initVerify(caKey);
            v.update(signed);
            return v.verify(toVerify);
        } catch (GeneralSecurityException | SshFormatException | IllegalArgumentException e) {
            return false;
        }
    }

    private static void fixed(BigInteger v, byte[] out, int off, int len) {
        byte[] b = v.toByteArray();
        int start = Math.max(0, b.length - len);
        System.arraycopy(b, start, out, off + len - (b.length - start), b.length - start);
    }

    // ------------------------------------------------------------------ validity

    private static final Pattern RELATIVE = Pattern.compile("([+-])((?:\\d+[sSmMhHdDwW]?)+)");
    private static final Pattern PART = Pattern.compile("(\\d+)([sSmMhHdDwW]?)");

    /**
     * Parses a validity interval the way {@code ssh-keygen -V} does: {@code from:to}, or a single
     * end time meaning "from now". Each time is {@code always}/{@code forever}, relative
     * ({@code +52w}, {@code -5m}, {@code +1w2d}), a date {@code YYYYMMDD} or
     * {@code YYYYMMDDHHMM[SS]} in {@code zone} (UTC with a trailing {@code Z}), or {@code 0x}
     * hex seconds.
     */
    public static Validity parseValidity(String spec, Instant now, ZoneId zone) {
        String s = spec == null ? "" : spec.strip();
        if (s.isEmpty()) {
            throw new IllegalArgumentException("Enter a validity, e.g. +52w or always:forever");
        }
        int colon = s.indexOf(':');
        long from;
        long to;
        if (colon < 0) {
            from = now.getEpochSecond();
            to = time(s, now, zone, false);
        } else {
            from = time(s.substring(0, colon), now, zone, true);
            to = time(s.substring(colon + 1), now, zone, false);
        }
        if (Long.compareUnsigned(from, to) >= 0) {
            throw new IllegalArgumentException("The interval ends before it starts");
        }
        return new Validity(from, to);
    }

    private static long time(String t, Instant now, ZoneId zone, boolean start) {
        String v = t.strip();
        String lower = v.toLowerCase(Locale.ROOT);
        if (lower.equals("always")) {
            if (!start) {
                throw new IllegalArgumentException("\"always\" can only be the start time");
            }
            return 0;
        }
        if (lower.equals("forever")) {
            if (start) {
                throw new IllegalArgumentException("\"forever\" can only be the end time");
            }
            return FOREVER;
        }
        if (lower.startsWith("0x")) {
            try {
                return Long.parseUnsignedLong(v.substring(2), 16);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Bad hex time: " + v);
            }
        }
        Matcher rel = RELATIVE.matcher(v);
        if (rel.matches()) {
            long secs = 0;
            Matcher part = PART.matcher(rel.group(2));
            while (part.find()) {
                long n = Long.parseLong(part.group(1));
                secs += n * switch (part.group(2).toLowerCase(Locale.ROOT)) {
                    case "m" -> 60;
                    case "h" -> 3600;
                    case "d" -> 86400;
                    case "w" -> 604800;
                    default -> 1;
                };
            }
            return now.getEpochSecond() + (rel.group(1).equals("-") ? -secs : secs);
        }
        boolean utc = v.endsWith("Z") || v.endsWith("z");
        String digits = utc ? v.substring(0, v.length() - 1) : v;
        ZoneId z = utc ? ZoneOffset.UTC : zone;
        try {
            LocalDateTime dt = switch (digits.length()) {
                case 8 -> LocalDate.parse(digits, DateTimeFormatter.BASIC_ISO_DATE).atStartOfDay();
                case 12 -> LocalDateTime.parse(digits, DateTimeFormatter.ofPattern("uuuuMMddHHmm"));
                case 14 -> LocalDateTime.parse(digits, DateTimeFormatter.ofPattern("uuuuMMddHHmmss"));
                default -> throw new DateTimeParseException("length", digits, 0);
            };
            return dt.atZone(z).toEpochSecond();
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Can't read \"" + v + "\": use +52w, -5m, YYYYMMDD, YYYYMMDDHHMM[SS][Z], always or forever");
        }
    }

    /** The equivalent ssh-keygen command for a signing request. */
    public static String sshKeygenCommand(Request req, String validitySpec, String caFile, String pubFile) {
        StringBuilder sb = new StringBuilder("ssh-keygen -s ").append(caFile).append(" -I ").append(quote(req.keyId()));
        if (req.host()) {
            sb.append(" -h");
        }
        List<String> principals = req.principals().stream().map(String::strip).filter(p -> !p.isEmpty()).toList();
        if (!principals.isEmpty()) {
            sb.append(" -n ").append(quote(String.join(",", principals)));
        }
        if (validitySpec != null && !validitySpec.isBlank()) {
            sb.append(" -V ").append(quote(validitySpec.strip()));
        }
        if (req.serial() != 0) {
            sb.append(" -z ").append(Long.toUnsignedString(req.serial()));
        }
        if (!req.host()) {
            if (!new java.util.HashSet<>(req.extensions()).equals(new java.util.HashSet<>(DEFAULT_USER_EXTENSIONS))) {
                sb.append(" -O clear");
                for (String e : req.extensions()) {
                    sb.append(" -O ").append(e);
                }
            }
            for (Map.Entry<String, String> e : new TreeMap<>(req.criticalOptions()).entrySet()) {
                sb.append(" -O ").append(quote(e.getKey() + "=" + e.getValue()));
            }
        }
        return sb.append(' ').append(pubFile).toString();
    }

    private static String quote(String s) {
        return s.matches("[A-Za-z0-9@%+=:,./_-]+") ? s : "'" + s.replace("'", "'\\''") + "'";
    }
}
