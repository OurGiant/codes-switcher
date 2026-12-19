package com.ourgiant.crypt.crypto.ssh;

import com.ourgiant.crypt.crypto.ssh.SshKeys.KeyType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.KeyPair;
import java.util.List;

import static com.ourgiant.crypt.crypto.ssh.SshFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class SshPublicKeyTest {

    @Test
    void fingerprintsAndRandomArtMatchSshKeygen() {
        SshPublicKey k = SshPublicKey.parseLine(ED_PUB);
        assertEquals("ssh-ed25519", k.type());
        assertEquals("fixture@example", k.comment());
        assertEquals(256, k.bits());
        assertEquals(ED_SHA256, k.sha256Fingerprint());
        assertEquals(ED_MD5, k.md5Fingerprint());
        assertEquals(ED_RANDOMART, k.randomArt());
        assertEquals(ED_PUB, k.toLine());
        assertTrue(k.warnings().isEmpty());
    }

    @Test
    void ecdsaKeyReadsCurveSize() {
        SshPublicKey k = SshPublicKey.parseLine(EC384_PUB);
        assertEquals(384, k.bits());
        assertEquals("ECDSA", k.displayType());
        assertEquals(EC384_SHA256, k.sha256Fingerprint());
        assertTrue(k.javaKey().isPresent());
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {"ED25519", "ECDSA_P256", "ECDSA_P521", "RSA_2048"})
    void javaKeysRoundTripThroughWireFormat(KeyType type) throws Exception {
        KeyPair kp = SshKeys.generate(type);
        SshPublicKey k = SshPublicKey.of(kp.getPublic(), "me@host");
        SshPublicKey back = SshPublicKey.parseLine(k.toLine());
        assertEquals(k, back);
        assertEquals("me@host", back.comment());
        assertArrayEquals(kp.getPublic().getEncoded(), back.javaKey().orElseThrow().getEncoded());
    }

    @Test
    void convertsBetweenFormats() {
        SshPublicKey k = SshPublicKey.parseLine(EC384_PUB);
        SshKeys.Found fromPem = SshKeys.readPublicKey(k.toPem());
        assertEquals(SshKeys.Source.PEM_PUBLIC_KEY, fromPem.source());
        assertEquals(k, fromPem.key());

        SshKeys.Found fromRfc = SshKeys.readPublicKey(k.toRfc4716());
        assertEquals(SshKeys.Source.RFC4716, fromRfc.source());
        assertEquals(k, fromRfc.key());
        assertEquals("ec fixture", fromRfc.key().comment());
    }

    @Test
    void rfc4716LongQuotedCommentRoundTrips() {
        String comment = "a \"quoted\" comment that is long enough to need wrapping across several header lines, really";
        SshPublicKey k = new SshPublicKey("ssh-ed25519", SshPublicKey.parseLine(ED_PUB).blob(), comment);
        String text = k.toRfc4716();
        assertTrue(text.lines().allMatch(l -> l.length() <= 72), text);
        assertEquals(comment, SshKeys.readPublicKey(text).key().comment());
    }

    @Test
    void readsCertificateDetails() {
        SshPublicKey cert = SshPublicKey.parseLine(ED_CERT);
        assertTrue(cert.isCertificate());
        assertEquals("ssh-ed25519", cert.baseType());
        assertEquals("ED25519-CERT", cert.displayType());
        // Like ssh-keygen -l, a certificate has the fingerprint of the key it certifies.
        assertEquals(ED_SHA256, cert.sha256Fingerprint());
        assertEquals(ED_PUB.substring(0, ED_PUB.lastIndexOf(' ')),
                new SshPublicKey(SshPublicKey.ED25519, cert.plainBlob(), "").toLine());
        SshPublicKey.CertInfo info = cert.certificate().orElseThrow();
        assertEquals("alice-cert", info.keyId());
        assertEquals(List.of("alice", "bob"), info.principals());
        assertFalse(info.hostCert());
        assertEquals(List.of("force-command /bin/true"), info.criticalOptions());
        assertTrue(info.extensions().contains("permit-pty"));
        assertEquals(EC384_SHA256, info.signingKey().sha256Fingerprint());
        assertEquals("2025-01-01", info.validity().substring(0, 10));
    }

    @Test
    void rejectsMismatchedAndBrokenLines() {
        String swapped = ED_PUB.replace("ssh-ed25519 ", "ssh-rsa ");
        assertThrows(SshFormatException.class, () -> SshPublicKey.parseLine(swapped));
        assertThrows(SshFormatException.class, () -> SshPublicKey.parseLine("ssh-ed25519 not*base64"));
        assertThrows(SshFormatException.class, () -> SshPublicKey.parseLine("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAJS"));
        assertThrows(SshFormatException.class, () -> SshPublicKey.parseLine("justoneword"));
    }

    @Test
    void warnsAboutWeakKeys() throws Exception {
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        SshPublicKey weak = SshPublicKey.of(g.generateKeyPair().getPublic(), "");
        assertTrue(weak.warnings().getFirst().contains("under 2048"));

        java.security.KeyPairGenerator d = java.security.KeyPairGenerator.getInstance("DSA");
        d.initialize(1024);
        SshPublicKey dsa = SshPublicKey.parseLine(SshPublicKey.of(d.generateKeyPair().getPublic(), "").toLine());
        assertEquals("DSA", dsa.displayType());
        assertTrue(dsa.warnings().getFirst().contains("DSA"));
    }
}
