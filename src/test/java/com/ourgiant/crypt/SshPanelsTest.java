package com.ourgiant.crypt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class SshPanelsTest {

    private static final String ED_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAJScgbhQ1jN8t7pz7Zk6UrTuOfxO8QFtYWGuyWMDTdz fixture@example";

    @Test
    void reportListsEveryLineAndHostMatches() {
        String text = "# comment\n" + ED_PUB + "\nexample.com,10.0.0.1 " + ED_PUB + "\nbroken line\n";
        String r = SshPanels.report(text, "example.com", 22, false);
        assertTrue(r.startsWith("2 keys, 1 line with errors"), r);
        assertTrue(r.contains("Line 2 · public key"));
        assertTrue(r.contains("Line 3 · known_hosts entry"));
        assertTrue(r.contains("WhD9eztjXOMh3BsBv3eMRp659OL5M9snAA8wmsoCsmM"));
        assertTrue(r.contains("Line 4"));
        assertTrue(r.contains("Host check: example.com\n  line 3:"), r);
        assertFalse(r.contains("+--[ED25519 256]--+"));

        String other = SshPanels.report(text, "other.example.com", 2222, true);
        assertTrue(other.contains("No known_hosts line matches"));
        assertTrue(other.contains("+--[ED25519 256]--+"));
    }

    @Test
    void reportsPuttyKeys() {
        String ppk = """
                PuTTY-User-Key-File-2: ssh-ed25519
                Encryption: aes256-cbc
                Comment: ed c
                Public-Lines: 2
                AAAAC3NzaC1lZDI1NTE5AAAAIFPhOkUATosDTo6wf4VGdt/Id0vbwoUrF8+FWw24
                DNNw
                Private-Lines: 1
                hSDA211Yof4nmZWRCWprXTWXfvvzV/1N67NOHyWWqaAZiusosOwtU3RJLjDEc2dM
                Private-MAC: 4610e0c1aeca0e1e00ee2da306a4d74f00efd652
                """;
        String r = SshPanels.report(ppk, "", 22, false);
        assertTrue(r.startsWith("PuTTY private key (.ppk version 2)"), r);
        assertTrue(r.contains("re-save as v3"));
        assertTrue(r.contains("Comment:    ed c"));
    }

    @Test
    void certificateHowToNamesTheRightSshdSetting() throws Exception {
        var ca = com.ourgiant.crypt.crypto.ssh.SshPublicKey.parseLine(ED_PUB);
        String user = SshCertificatePanel.howTo(false, ca, java.util.List.of("alice"));
        assertTrue(user.contains("TrustedUserCAKeys /etc/ssh/user_ca.pub"));
        assertTrue(user.contains(ca.toLine().substring(0, ca.toLine().lastIndexOf(' '))));
        assertFalse(user.contains("fixture@example"), "the CA line drops the comment");
        String host = SshCertificatePanel.howTo(true, ca, java.util.List.of("*.example.com"));
        assertTrue(host.contains("HostCertificate"));
        assertTrue(host.contains("@cert-authority *.example.com ssh-ed25519 "));
    }

    @Test
    void savesConfigWithBackup(@TempDir Path dir) throws Exception {
        Path cfg = dir.resolve("config");
        assertNull(SshConfigPanel.save(cfg, "Host a"));
        assertEquals("Host a\n", Files.readString(cfg));
        assertEquals("config.bak", SshConfigPanel.save(cfg, "Host b\n"));
        assertEquals("Host a\n", Files.readString(dir.resolve("config.bak")));
        assertEquals("Host b\n", Files.readString(cfg));
    }

    @Test
    void writesPrivateKeysOwnerOnly(@TempDir Path dir) throws Exception {
        assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("posix"));
        Path p = dir.resolve("id_test");
        Files.writeString(p, "old");
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-r--r--"));
        SshPanels.writeOwnerOnly(p, "secret");
        assertEquals("secret", Files.readString(p));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(p)));
    }
}
