package com.ourgiant.crypt.crypto.ssh;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class SshConfigTest {

    static final String CONFIG = """
            # personal
            Host *
                ForwardAgent yes
                ServerAliveInterval 30

            Host web web-? !web-x
                HostName %h.example.com
                User deploy
                IdentityFile ~/.ssh/id_web
                IdentityFile ~/.ssh/id_backup
                User ignored

            Host bastion
                HostName=203.0.113.7
                Port 2222
                StrictHostKeyChecking no
                Frobnicate yes
                Protocol 2

            Match host *.internal
                User ops
            """;

    @Test
    void findsCommonMistakes() {
        List<SshConfig.Issue> issues = SshConfig.parse(CONFIG).check();
        Map<Integer, String> byLine = issues.stream().collect(Collectors.toMap(SshConfig.Issue::line, SshConfig.Issue::message, (a, b) -> a + " | " + b));
        assertTrue(byLine.get(2).contains("Host *"), issues.toString());
        assertTrue(byLine.get(3).contains("ForwardAgent"), issues.toString());
        assertTrue(byLine.get(11).contains("already set on line 8"));
        assertTrue(byLine.get(16).contains("StrictHostKeyChecking"));
        assertTrue(byLine.get(17).contains("Unknown keyword"));
        assertTrue(byLine.get(18).contains("Protocol"));
        assertTrue(byLine.get(20).contains("Match"));
        assertFalse(byLine.containsKey(10), "IdentityFile may repeat");
    }

    @Test
    void resolvesFirstValueWins() {
        SshConfig c = SshConfig.parse(CONFIG);
        Map<String, List<String>> web = c.resolve("web-1").stream()
                .collect(Collectors.toMap(SshConfig.Resolved::keyword, SshConfig.Resolved::values));
        assertEquals(List.of("yes"), web.get("ForwardAgent"));
        assertEquals(List.of("web-1.example.com"), web.get("HostName"));
        assertEquals(List.of("deploy"), web.get("User"));
        assertEquals(List.of("~/.ssh/id_web", "~/.ssh/id_backup"), web.get("IdentityFile"));

        Map<String, List<String>> x = c.resolve("web-x").stream()
                .collect(Collectors.toMap(SshConfig.Resolved::keyword, SshConfig.Resolved::values));
        assertNull(x.get("HostName"), "negated pattern excludes the block");

        Map<String, List<String>> b = c.resolve("BASTION").stream()
                .collect(Collectors.toMap(SshConfig.Resolved::keyword, SshConfig.Resolved::values));
        assertEquals(List.of("203.0.113.7"), b.get("HostName"));
        assertEquals(List.of("2222"), b.get("Port"));
        assertEquals(List.of("web", "bastion"), c.hostAliases());
    }

    @Test
    void cleanConfigHasNoProblems() {
        List<SshConfig.Issue> issues = SshConfig.parse("Host a\n  HostName a.example.com\n\nHost *\n  ServerAliveInterval 60\n").check();
        assertEquals(1, issues.size());
        assertEquals("No problems found.", issues.getFirst().message());
    }

    @Test
    void reportsMissingValuesAndBadPorts() {
        List<SshConfig.Issue> issues = SshConfig.parse("Host a\n  User\n  Port 99999\n  IdentitiesOnly maybe\n").check();
        assertEquals(3, issues.stream().filter(i -> i.severity() == SshConfig.Severity.ERROR).count(), issues.toString());
    }

    @Test
    void buildsHostBlockAndCommand() {
        var e = new SshConfig.HostEntry("db", "db1.internal", "alice", 2200, "~/.ssh/id_ed25519", true, "bastion", false,
                List.of("5432 localhost:5432"), 60, true);
        assertEquals("""
                Host db
                    HostName db1.internal
                    User alice
                    Port 2200
                    IdentityFile ~/.ssh/id_ed25519
                    IdentitiesOnly yes
                    ProxyJump bastion
                    LocalForward 5432 localhost:5432
                    ServerAliveInterval 60
                    AddKeysToAgent yes
                """, e.toConfig());
        assertEquals("ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes -p 2200 -J bastion -L 5432:localhost:5432 "
                + "-o ServerAliveInterval=60 alice@db1.internal", e.toCommand());
        assertThrows(IllegalArgumentException.class,
                () -> new SshConfig.HostEntry(" ", "", "", 22, "", false, "", false, List.of(), 0, false).toConfig());
    }

    @Test
    void insertsBeforeCatchAll() {
        String block = "Host new\n    HostName n\n";
        String out = SshConfig.insertHost("Host a\n  User x\n\n# defaults\nHost *\n  ServerAliveInterval 30\n", block);
        assertEquals("Host a\n  User x\n\nHost new\n    HostName n\n\n# defaults\nHost *\n  ServerAliveInterval 30\n", out);
        assertEquals("Host a\n\nHost new\n    HostName n\n", SshConfig.insertHost("Host a\n", block));
        assertEquals(block, SshConfig.insertHost("", block));
    }
}
