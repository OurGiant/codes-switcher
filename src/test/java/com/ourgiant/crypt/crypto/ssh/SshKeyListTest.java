package com.ourgiant.crypt.crypto.ssh;

import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;

import static com.ourgiant.crypt.crypto.ssh.SshFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class SshKeyListTest {

    @Test
    void readsAuthorizedKeysWithOptions() {
        String text = """
                # my keys
                %s

                from="10.0.0.0/8,192.168.1.*",command="/usr/bin/backup --run now",no-pty %s
                no-pty,frobnicate %s
                """.formatted(ED_PUB, EC384_PUB, ED_PUB);
        List<SshKeyList.Entry> entries = SshKeyList.parse(text);
        assertEquals(3, entries.size());

        SshKeyList.Entry plain = entries.get(0);
        assertEquals(SshKeyList.Kind.PUBLIC_KEY, plain.kind());
        assertEquals(2, plain.line());
        assertEquals("fixture@example", plain.key().comment());

        SshKeyList.Entry withOptions = entries.get(1);
        assertEquals(SshKeyList.Kind.AUTHORIZED_KEY, withOptions.kind());
        assertTrue(withOptions.prefix().startsWith("from=\"10.0.0.0/8"));
        assertEquals("ec fixture", withOptions.key().comment());
        assertTrue(withOptions.warnings().isEmpty(), withOptions.warnings().toString());

        SshKeyList.Entry bad = entries.get(2);
        assertTrue(bad.warnings().stream().anyMatch(w -> w.contains("frobnicate")));
        assertTrue(bad.warnings().stream().anyMatch(w -> w.contains("Same key as line 2")));
    }

    @Test
    void readsKnownHostsAndMatchesHosts() {
        String hashed = SshKeyList.hashHost("git.example.com", 22);
        String text = String.join("\n",
                "github.com,140.82.112.3 " + ED_PUB.substring(0, ED_PUB.lastIndexOf(' ')),
                "[bastion.example.com]:2222 " + EC384_PUB,
                "@cert-authority *.corp.example.com,!evil.corp.example.com " + EC384_PUB,
                hashed + " " + ED_PUB);
        List<SshKeyList.Entry> e = SshKeyList.parse(text);
        assertTrue(e.stream().allMatch(x -> x.kind() == SshKeyList.Kind.KNOWN_HOST), e.toString());
        assertEquals("@cert-authority", e.get(2).marker());

        assertTrue(SshKeyList.hostMatches(e.get(0).prefix(), "GitHub.com", 22));
        assertTrue(SshKeyList.hostMatches(e.get(0).prefix(), "140.82.112.3", 22));
        assertFalse(SshKeyList.hostMatches(e.get(0).prefix(), "github.com", 2222));
        assertTrue(SshKeyList.hostMatches(e.get(1).prefix(), "bastion.example.com", 2222));
        assertTrue(SshKeyList.hostMatches(e.get(2).prefix(), "db1.corp.example.com", 22));
        assertFalse(SshKeyList.hostMatches(e.get(2).prefix(), "evil.corp.example.com", 22));
        assertTrue(SshKeyList.hostMatches(e.get(3).prefix(), "git.example.com", 22));
        assertFalse(SshKeyList.hostMatches(e.get(3).prefix(), "git.example.org", 22));
    }

    @Test
    void hashedHostMatchesOpenSshFormat() {
        // HMAC-SHA1 keyed by the salt over the host name, as ssh-keygen -H writes it.
        byte[] salt = new byte[20];
        String field = SshKeyList.hashHost("example.com", salt);
        assertTrue(field.startsWith("|1|" + Base64.getEncoder().encodeToString(salt) + "|"));
        assertTrue(SshKeyList.hostMatches(field, "example.com", 22));
    }

    @Test
    void buildsKnownHostsLines() {
        SshPublicKey k = SshPublicKey.parseLine(ED_PUB);
        String plain = SshKeyList.knownHostsLine("Example.com", 2200, k, false);
        assertEquals("[example.com]:2200 " + ED_PUB.substring(0, ED_PUB.lastIndexOf(' ')), plain);
        String hashed = SshKeyList.knownHostsLine("example.com", 22, k, true);
        SshKeyList.Entry e = SshKeyList.parse(hashed).getFirst();
        assertEquals(k, e.key());
        assertTrue(SshKeyList.hostMatches(e.prefix(), "example.com", 22));
        assertThrows(IllegalArgumentException.class, () -> SshKeyList.knownHostsLine(" ", 22, k, false));
    }

    @Test
    void reportsLinesWithoutKeys() {
        List<SshKeyList.Entry> e = SshKeyList.parse("hello world\nssh-ed25519 AAAA!!");
        assertEquals(2, e.size());
        assertFalse(e.get(0).ok());
        assertFalse(e.get(1).ok());
        assertTrue(e.get(1).error().contains("Base64"));
    }

    @Test
    void globMatching() {
        assertTrue(SshKeyList.glob("*.example.com", "a.b.example.com"));
        assertTrue(SshKeyList.glob("host?", "host1"));
        assertFalse(SshKeyList.glob("host?", "host12"));
        assertTrue(SshKeyList.glob("*", "anything"));
    }
}
