package com.ourgiant.crypt.crypto.ssh;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Generating SSH key pairs, and reading a public key from whatever form the user pastes. */
public final class SshKeys {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The key types ssh-keygen offers, in the order a user should consider them. */
    public enum KeyType {
        ED25519("Ed25519 (recommended)", "ed25519", 0, "id_ed25519"),
        ECDSA_P256("ECDSA P-256", "ecdsa", 256, "id_ecdsa"),
        ECDSA_P384("ECDSA P-384", "ecdsa", 384, "id_ecdsa"),
        ECDSA_P521("ECDSA P-521", "ecdsa", 521, "id_ecdsa"),
        RSA_3072("RSA 3072", "rsa", 3072, "id_rsa"),
        RSA_4096("RSA 4096", "rsa", 4096, "id_rsa"),
        RSA_2048("RSA 2048 (legacy systems)", "rsa", 2048, "id_rsa");

        private final String label;
        /** ssh-keygen's {@code -t} value. */
        public final String sshKeygenType;
        /** {@code -b} for ssh-keygen, or 0 if it doesn't take one. */
        public final int bits;
        /** The file name ssh-keygen suggests in ~/.ssh. */
        public final String defaultFileName;

        KeyType(String label, String sshKeygenType, int bits, String defaultFileName) {
            this.label = label;
            this.sshKeygenType = sshKeygenType;
            this.bits = bits;
            this.defaultFileName = defaultFileName;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private SshKeys() {
    }

    public static KeyPair generate(KeyType type) throws GeneralSecurityException {
        KeyPairGenerator g;
        switch (type) {
            case ED25519 -> g = KeyPairGenerator.getInstance("Ed25519");
            case ECDSA_P256, ECDSA_P384, ECDSA_P521 -> {
                g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp" + type.bits + "r1"), RANDOM);
            }
            default -> {
                g = KeyPairGenerator.getInstance("RSA");
                g.initialize(new RSAKeyGenParameterSpec(type.bits, RSAKeyGenParameterSpec.F4), RANDOM);
            }
        }
        return g.generateKeyPair();
    }

    /**
     * The equivalent ssh-keygen command, so users can see (and repeat) what was done. Quotes the
     * comment for a POSIX shell.
     */
    public static String sshKeygenCommand(KeyType type, String comment, boolean passphrase) {
        StringBuilder sb = new StringBuilder("ssh-keygen -t ").append(type.sshKeygenType);
        if (type.bits > 0) {
            sb.append(" -b ").append(type.bits);
        }
        if (comment != null && !comment.isBlank()) {
            sb.append(" -C '").append(comment.replace("'", "'\\''")).append('\'');
        }
        sb.append(" -f ~/.ssh/").append(type.defaultFileName);
        if (!passphrase) {
            sb.append(" -N ''");
        }
        return sb.toString();
    }

    /** Private key file formats this tool writes. */
    public enum PrivateFormat {
        OPENSSH("OpenSSH (ssh, Git, most tools)", ""),
        PPK3("PuTTY .ppk v3 (PuTTY 0.75+)", ".ppk"),
        PPK2("PuTTY .ppk v2 (older PuTTY, WinSCP 5)", ".ppk");

        private final String label;
        /** Added to the file name when saving. */
        public final String extension;

        PrivateFormat(String label, String extension) {
            this.label = label;
            this.extension = extension;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    /** A decrypted private key file, from either format. {@code keys} is null for FIDO keys. */
    public record PrivateKeyFile(SshPublicKey publicKey, KeyPair keys, String comment, PrivateFormat format, boolean encrypted) {
    }

    public static boolean looksLikePrivateKey(String text) {
        return OpenSshPrivateKey.looksLikeKey(text) || PuttyKey.looksLikePpk(text);
    }

    /**
     * Reads an OpenSSH or PuTTY private key.
     *
     * @throws OpenSshPrivateKey.PassphraseRequiredException if it's encrypted and no passphrase was given
     * @throws OpenSshPrivateKey.WrongPassphraseException    if the passphrase is wrong
     */
    public static PrivateKeyFile readPrivateKey(String text, char[] passphrase) {
        if (PuttyKey.looksLikePpk(text)) {
            PuttyKey.Decoded d = PuttyKey.decode(text, passphrase);
            return new PrivateKeyFile(d.publicKey(), d.keys(), d.comment(), d.version() == 3 ? PrivateFormat.PPK3 : PrivateFormat.PPK2,
                    d.encrypted());
        }
        if (OpenSshPrivateKey.looksLikeKey(text)) {
            OpenSshPrivateKey.Decoded d = OpenSshPrivateKey.decode(text, passphrase);
            return new PrivateKeyFile(d.publicKey(), d.keys(), d.comment(), PrivateFormat.OPENSSH, d.encrypted());
        }
        throw new SshFormatException("Not an OpenSSH or PuTTY private key");
    }

    /** Writes a private key; no passphrase if it's null or empty. */
    public static String writePrivateKey(KeyPair keys, String comment, char[] passphrase, PrivateFormat format)
            throws GeneralSecurityException {
        if (keys == null) {
            throw new SshFormatException("Security-key (FIDO) private keys can't be converted here");
        }
        return switch (format) {
            case OPENSSH -> OpenSshPrivateKey.encode(keys, comment, passphrase);
            case PPK3 -> PuttyKey.encode(keys, comment, passphrase, 3);
            case PPK2 -> PuttyKey.encode(keys, comment, passphrase, 2);
        };
    }

    /** What the pasted text turned out to be. */
    public enum Source { OPENSSH_LINE, RFC4716, PEM_PUBLIC_KEY, X509_CERTIFICATE, OPENSSH_PRIVATE_KEY, PUTTY_KEY }

    /** A public key read from pasted text, with where it came from. */
    public record Found(SshPublicKey key, Source source) {
    }

    /**
     * Reads one public key from: an OpenSSH line ({@code .pub}, authorized_keys or known_hosts),
     * an RFC 4716 "SSH2" block, a PEM "PUBLIC KEY", an X.509 certificate, or an OpenSSH private
     * key or PuTTY .ppk (whose public halves are stored unencrypted).
     */
    public static Found readPublicKey(String text) {
        if (text == null || text.isBlank()) {
            throw new SshFormatException("Paste a key first");
        }
        String t = text.strip();
        if (OpenSshPrivateKey.looksLikeKey(t)) {
            return new Found(OpenSshPrivateKey.publicKeyOf(t), Source.OPENSSH_PRIVATE_KEY);
        }
        if (PuttyKey.looksLikePpk(t)) {
            return new Found(PuttyKey.info(t).publicKey(), Source.PUTTY_KEY);
        }
        if (t.startsWith("---- BEGIN SSH2 PUBLIC KEY ----")) {
            return new Found(parseRfc4716(t), Source.RFC4716);
        }
        if (t.contains("-----BEGIN CERTIFICATE-----")) {
            try {
                X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(t.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
                String cn = cert.getSubjectX500Principal().getName();
                return new Found(SshPublicKey.of(cert.getPublicKey(), cn), Source.X509_CERTIFICATE);
            } catch (CertificateException e) {
                throw new SshFormatException("Couldn't read the certificate: " + e.getMessage(), e);
            }
        }
        if (t.contains("-----BEGIN PUBLIC KEY-----")) {
            return new Found(SshPublicKey.of(spki(pemBody(t, "PUBLIC KEY")), ""), Source.PEM_PUBLIC_KEY);
        }
        if (t.contains("PRIVATE KEY-----")) {
            throw new SshFormatException("That's a PEM private key. Paste its public key (or an OpenSSH private key) instead.");
        }
        for (SshKeyList.Entry e : SshKeyList.parse(t)) {
            if (e.ok()) {
                return new Found(e.key(), Source.OPENSSH_LINE);
            }
            throw new SshFormatException(e.error());
        }
        throw new SshFormatException("No key found");
    }

    static SshPublicKey parseRfc4716(String text) {
        List<String> lines = new ArrayList<>(List.of(text.split("\\R")));
        StringBuilder body = new StringBuilder();
        String comment = "";
        boolean inBody = false;
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i).strip();
            if (line.startsWith("---- END SSH2 PUBLIC KEY ----")) {
                break;
            }
            if (!inBody && line.contains(":")) {
                StringBuilder header = new StringBuilder(line);
                while (header.toString().endsWith("\\") && i + 1 < lines.size()) {
                    header.setLength(header.length() - 1);
                    header.append(lines.get(++i).strip());
                }
                String h = header.toString();
                String name = h.substring(0, h.indexOf(':')).strip();
                String value = h.substring(h.indexOf(':') + 1).strip();
                if (name.equalsIgnoreCase("Comment")) {
                    if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                        value = value.substring(1, value.length() - 1).replace("\\\"", "\"").replace("\\\\", "\\");
                    }
                    comment = value;
                }
                continue;
            }
            inBody = true;
            body.append(line);
        }
        try {
            return SshPublicKey.fromBlob(Base64.getDecoder().decode(body.toString()), comment);
        } catch (IllegalArgumentException e) {
            throw new SshFormatException("The SSH2 key body isn't valid Base64");
        }
    }

    private static byte[] pemBody(String text, String label) {
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int s = text.indexOf(begin);
        int e = text.indexOf(end, s);
        if (s < 0 || e < 0) {
            throw new SshFormatException("Missing " + (s < 0 ? begin : end));
        }
        try {
            return Base64.getMimeDecoder().decode(text.substring(s + begin.length(), e));
        } catch (IllegalArgumentException ex) {
            throw new SshFormatException("PEM body isn't valid Base64");
        }
    }

    private static PublicKey spki(byte[] der) {
        for (String alg : new String[]{"RSA", "EC", "Ed25519", "DSA"}) {
            try {
                return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(der));
            } catch (GeneralSecurityException ignored) {
                // try the next algorithm
            }
        }
        throw new SshFormatException("Not an RSA, EC, Ed25519 or DSA public key");
    }
}
