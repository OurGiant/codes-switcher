package com.ourgiant.crypt.crypto.ssh;

import com.ourgiant.crypt.crypto.ssh.SshKeys.KeyType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.KeyPair;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static com.ourgiant.crypt.crypto.ssh.SshFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class SshCertificatesTest {

    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");

    @Test
    void verifiesCertificateMadeBySshKeygen() {
        SshPublicKey cert = SshPublicKey.parseLine(ED_CERT);
        assertTrue(SshCertificates.verify(cert));
        assertEquals("ecdsa-sha2-nistp384", SshCertificates.signatureAlgorithm(cert));
    }

    @Test
    void detectsTampering() {
        byte[] blob = SshPublicKey.parseLine(ED_CERT).blob().clone();
        // Flip a bit inside the key ID ("alice-cert").
        String text = new String(blob, java.nio.charset.StandardCharsets.ISO_8859_1);
        blob[text.indexOf("alice-cert")] ^= 1;
        SshPublicKey tampered = SshPublicKey.fromBlob(blob, "");
        assertFalse(SshCertificates.verify(tampered));
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {"ED25519", "ECDSA_P256", "ECDSA_P521", "RSA_2048"})
    void signsWithEachCaType(KeyType caType) throws Exception {
        KeyPair ca = SshKeys.generate(caType);
        SshPublicKey subject = SshPublicKey.parseLine(EC384_PUB);
        var req = new SshCertificates.Request(subject, false, "alice@corp", List.of("alice", " root "), 0, SshCertificates.FOREVER, 42,
                Map.of("source-address", "10.0.0.0/8", "force-command", "/bin/true"), SshCertificates.DEFAULT_USER_EXTENSIONS);
        SshPublicKey cert = SshCertificates.sign(req, ca, null);
        assertEquals("ecdsa-sha2-nistp384-cert-v01@openssh.com", cert.type());
        assertEquals("ec fixture", cert.comment());
        assertTrue(SshCertificates.verify(cert));
        SshPublicKey.CertInfo info = cert.certificate().orElseThrow();
        assertEquals(List.of("alice", "root"), info.principals());
        assertEquals(42, info.serial());
        assertTrue(info.neverExpires());
        assertEquals(List.of("force-command /bin/true", "source-address 10.0.0.0/8"), info.criticalOptions());
        assertEquals(SshPublicKey.of(ca.getPublic(), ""), info.signingKey());
        assertArrayEquals(subject.javaKey().orElseThrow().getEncoded(), cert.javaKey().orElseThrow().getEncoded());
    }

    @Test
    void hostCertificatesCarryNoOptions() throws Exception {
        KeyPair ca = SshKeys.generate(KeyType.ED25519);
        var req = new SshCertificates.Request(SshPublicKey.parseLine(ED_PUB), true, "web1", List.of("web1.example.com"), 10, 20, 0,
                Map.of("force-command", "x"), SshCertificates.DEFAULT_USER_EXTENSIONS);
        SshPublicKey.CertInfo info = SshCertificates.sign(req, ca, "host").certificate().orElseThrow();
        assertTrue(info.hostCert());
        assertTrue(info.criticalOptions().isEmpty());
        assertTrue(info.extensions().isEmpty());
    }

    @Test
    void refusesBadRequests() throws Exception {
        KeyPair ca = SshKeys.generate(KeyType.ED25519);
        SshPublicKey pub = SshPublicKey.parseLine(ED_PUB);
        assertThrows(SshFormatException.class, () -> SshCertificates.sign(
                new SshCertificates.Request(pub, false, " ", List.of(), 0, 1, 0, Map.of(), List.of()), ca, null));
        assertThrows(SshFormatException.class, () -> SshCertificates.sign(
                new SshCertificates.Request(pub, false, "id", List.of(), 5, 5, 0, Map.of(), List.of()), ca, null));
        assertThrows(SshFormatException.class, () -> SshCertificates.sign(
                new SshCertificates.Request(SshPublicKey.parseLine(ED_CERT), false, "id", List.of(), 0, 9, 0, Map.of(), List.of()), ca, null));
    }

    @Test
    void parsesValidityLikeSshKeygen() {
        long now = NOW.getEpochSecond();
        assertEquals(new SshCertificates.Validity(now, now + 52 * 604800), SshCertificates.parseValidity("+52w", NOW, ZoneOffset.UTC));
        assertEquals(new SshCertificates.Validity(now - 300, now + 86400 + 7200),
                SshCertificates.parseValidity("-5m:+1d2h", NOW, ZoneOffset.UTC));
        assertEquals(new SshCertificates.Validity(0, SshCertificates.FOREVER),
                SshCertificates.parseValidity("always:forever", NOW, ZoneOffset.UTC));
        assertEquals(Instant.parse("2027-01-01T00:00:00Z").getEpochSecond(),
                SshCertificates.parseValidity("20260101:20270101", NOW, ZoneOffset.UTC).to());
        assertEquals(Instant.parse("2026-12-31T23:30:00Z").getEpochSecond(),
                SshCertificates.parseValidity("always:202612312330Z", NOW, ZoneOffset.ofHours(5)).to());
        assertEquals(Instant.parse("2026-12-31T18:30:00Z").getEpochSecond(),
                SshCertificates.parseValidity("always:202612312330", NOW, ZoneOffset.ofHours(5)).to());
        assertEquals(0x10, SshCertificates.parseValidity("0x1:0x10", NOW, ZoneOffset.UTC).to());
        for (String bad : new String[]{"", "soon", "forever:always", "+1w:-1w", "2026"}) {
            assertThrows(IllegalArgumentException.class, () -> SshCertificates.parseValidity(bad, NOW, ZoneOffset.UTC), bad);
        }
    }

    @Test
    void buildsEquivalentCommand() {
        var req = new SshCertificates.Request(SshPublicKey.parseLine(ED_PUB), false, "alice laptop", List.of("alice", "ops"), 0, 1, 7,
                Map.of("force-command", "/usr/bin/backup now"), List.of("permit-pty"));
        assertEquals("ssh-keygen -s ca -I 'alice laptop' -n alice,ops -V +52w -z 7 -O clear -O permit-pty "
                + "-O 'force-command=/usr/bin/backup now' id_ed25519.pub",
                SshCertificates.sshKeygenCommand(req, "+52w", "ca", "id_ed25519.pub"));
    }
}
