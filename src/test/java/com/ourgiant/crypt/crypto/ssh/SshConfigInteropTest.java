package com.ourgiant.crypt.crypto.ssh;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Compares {@link SshConfig#resolve} with what the real {@code ssh -G} prints. Skipped without ssh. */
class SshConfigInteropTest {

    @Test
    void resolveAgreesWithSshG(@TempDir Path dir) throws Exception {
        String config = SshConfigTest.CONFIG.replace("    Frobnicate yes\n", "").replace("    Protocol 2\n", "")
                .replaceAll("(?s)Match host.*", "");
        Path file = dir.resolve("config");
        Files.writeString(file, config);
        for (String host : new String[]{"web", "web-1", "web-x", "bastion", "other"}) {
            Map<String, String> real = sshG(file, host);
            assumeTrue(real != null, "ssh not installed");
            for (SshConfig.Resolved r : SshConfig.parse(config).resolve(host)) {
                String k = r.keyword().toLowerCase(Locale.ROOT);
                if (!java.util.Set.of("hostname", "user", "port", "identityfile", "serveraliveinterval", "forwardagent").contains(k)) {
                    continue;   // ssh -G rewrites some values, e.g. "no" as "false"
                }
                String expected = r.values().getFirst();
                assertEquals(expected.toLowerCase(Locale.ROOT), real.get(k), host + " " + k);
            }
        }
    }

    private static Map<String, String> sshG(Path config, String host) throws Exception {
        Process p;
        try {
            p = new ProcessBuilder("ssh", "-G", "-F", config.toString(), host).redirectErrorStream(true).start();
        } catch (java.io.IOException e) {
            return null;
        }
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(p.waitFor(20, TimeUnit.SECONDS));
        assertEquals(0, p.exitValue(), out);
        Map<String, String> m = new HashMap<>();
        for (String line : out.split("\n")) {
            int sp = line.indexOf(' ');
            if (sp > 0) {
                m.putIfAbsent(line.substring(0, sp), line.substring(sp + 1).toLowerCase(Locale.ROOT));
            }
        }
        return m;
    }
}
