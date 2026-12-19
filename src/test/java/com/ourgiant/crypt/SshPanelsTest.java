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
