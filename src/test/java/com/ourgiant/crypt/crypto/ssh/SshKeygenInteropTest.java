package com.ourgiant.crypt.crypto.ssh;

import com.ourgiant.crypt.crypto.ssh.SshKeys.KeyType;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Checks keys this app writes against OpenSSH's own ssh-keygen, and the other way round. Skipped without ssh-keygen. */
class SshKeygenInteropTest {

    @TempDir
    Path dir;

    @BeforeAll
    static void needsSshKeygen() {
        boolean available;
        try {
            Process p = new ProcessBuilder("ssh-keygen", "-?").redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            available = p.waitFor(10, TimeUnit.SECONDS);
        } catch (IOException | InterruptedException e) {
            available = false;
        }
        assumeTrue(available, "ssh-keygen not installed");
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {"ED25519", "ECDSA_P256", "ECDSA_P521", "RSA_2048"})
    void sshKeygenReadsOurEncryptedKeys(KeyType type) throws Exception {
        KeyPair kp = SshKeys.generate(type);
        SshPublicKey pub = SshPublicKey.of(kp.getPublic(), "made by codes switcher");
        Path key = write("id_test", OpenSshPrivateKey.encode(kp, pub.comment(), "s3cret pass".toCharArray(), 4));
        String derived = run("ssh-keygen", "-y", "-P", "s3cret pass", "-f", key.toString()).strip();
        assertEquals(pub.toLine(), derived);

        Path pubFile = write("id_test.pub", pub.toLine() + "\n");
        String fp = run("ssh-keygen", "-l", "-f", pubFile.toString());
        assertTrue(fp.contains(pub.sha256Fingerprint()), fp);
        String art = run("ssh-keygen", "-lv", "-f", pubFile.toString());
        assertTrue(art.contains(pub.randomArt().strip()), art + "\nvs\n" + pub.randomArt());
    }

    @Test
    void sshKeygenReadsOurUnencryptedKey() throws Exception {
        KeyPair kp = SshKeys.generate(KeyType.ED25519);
        Path key = write("id_plain", OpenSshPrivateKey.encode(kp, "plain", null));
        assertEquals(SshPublicKey.of(kp.getPublic(), "plain").toLine(), run("ssh-keygen", "-y", "-f", key.toString()).strip());
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {"ED25519", "ECDSA_P384", "RSA_3072"})
    void weReadSshKeygenKeys(KeyType type) throws Exception {
        Path key = dir.resolve("k_" + type.name());
        List<String> cmd = new ArrayList<>(List.of("ssh-keygen", "-q", "-t", type.sshKeygenType, "-N", "pw", "-C", "from ssh-keygen",
                "-f", key.toString()));
        if (type.bits > 0) {
            cmd.addAll(List.of("-b", String.valueOf(type.bits)));
        }
        run(cmd.toArray(String[]::new));
        String expected = Files.readString(Path.of(key + ".pub")).strip();
        OpenSshPrivateKey.Decoded d = OpenSshPrivateKey.decode(Files.readString(key), "pw".toCharArray());
        assertEquals(expected, d.publicKey().toLine());
        assertNotNull(d.keys().getPrivate());

        // Re-encrypting with a new passphrase (like ssh-keygen -p) still opens in ssh-keygen.
        Path again = write("again_" + type.name(), OpenSshPrivateKey.encode(d.keys(), d.comment(), "new".toCharArray(), 4));
        assertEquals(expected, run("ssh-keygen", "-y", "-P", "new", "-f", again.toString()).strip());
    }

    @Test
    void hashedKnownHostsMatchSshKeygen() throws Exception {
        Path kh = write("known_hosts", SshKeyList.knownHostsLine("host.example.com", 2222, SshPublicKey.parseLine(SshFixtures.ED_PUB), true) + "\n");
        String found = run("ssh-keygen", "-F", "[host.example.com]:2222", "-f", kh.toString());
        assertTrue(found.contains("found: line 1"), found);
    }

    private Path write(String name, String content) throws IOException {
        Path p = dir.resolve(name);
        Files.writeString(p, content, StandardCharsets.UTF_8);
        try {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // not POSIX
        }
        return p;
    }

    private static String run(String... cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), "timed out: " + String.join(" ", cmd));
        assertEquals(0, p.exitValue(), String.join(" ", cmd) + "\n" + out);
        return out;
    }
}
