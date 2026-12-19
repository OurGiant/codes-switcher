package com.ourgiant.crypt.crypto.ssh;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads an OpenSSH client config ({@code ~/.ssh/config}), points out common mistakes, works out
 * which settings apply to a host the way ssh does (first value wins, {@code Host} patterns with
 * wildcards and negation), and writes new {@code Host} blocks.
 *
 * <p>{@code Match} blocks and {@code Include} files aren't evaluated; the check says so where they appear.
 */
public final class SshConfig {

    /** A {@code keyword value} line. {@code block} is -1 for lines before the first Host/Match. */
    public record Setting(int line, String keyword, String value, int block) {
    }

    /** A {@code Host} or {@code Match} line and the settings under it. */
    public record Block(int line, boolean match, List<String> patterns) {
    }

    /** One finding; {@code line} is 0 for the whole file. */
    public record Issue(int line, Severity severity, String message) {
    }

    public enum Severity { ERROR, WARNING, NOTE }

    /** A resolved setting: its value(s) and the line each came from. */
    public record Resolved(String keyword, List<String> values, List<Integer> lines) {
    }

    private final List<Block> blocks = new ArrayList<>();
    private final List<Setting> settings = new ArrayList<>();
    private final List<Issue> parseIssues = new ArrayList<>();

    private SshConfig() {
    }

    // ------------------------------------------------------------------ keywords

    /** Every ssh_config(5) keyword as of OpenSSH 10, lower-cased. */
    static final Set<String> KEYWORDS = Set.of("host", "match", "addkeystoagent", "addressfamily", "batchmode", "bindaddress",
            "bindinterface", "canonicaldomains", "canonicalizefallbacklocal", "canonicalizehostname", "canonicalizemaxdots",
            "canonicalizepermittedcnames", "casignaturealgorithms", "certificatefile", "channeltimeout", "checkhostip", "ciphers",
            "clearallforwardings", "compression", "connectionattempts", "connecttimeout", "controlmaster", "controlpath",
            "controlpersist", "dynamicforward", "enableescapecommandline", "enablesshkeysign", "escapechar", "exitonforwardfailure",
            "fingerprinthash", "forkafterauthentication", "forwardagent", "forwardx11", "forwardx11timeout", "forwardx11trusted",
            "gatewayports", "globalknownhostsfile", "gssapiauthentication", "gssapidelegatecredentials", "hashknownhosts",
            "hostbasedacceptedalgorithms", "hostbasedauthentication", "hostkeyalgorithms", "hostkeyalias", "hostname",
            "identitiesonly", "identityagent", "identityfile", "ignoreunknown", "include", "ipqos", "kbdinteractiveauthentication",
            "kbdinteractivedevices", "kexalgorithms", "knownhostscommand", "localcommand", "localforward", "loglevel", "logverbose",
            "macs", "nohostauthenticationforlocalhost", "numberofpasswordprompts", "obscurekeystroketiming",
            "passwordauthentication", "permitlocalcommand", "permitremoteopen", "pkcs11provider", "port", "preferredauthentications",
            "proxycommand", "proxyjump", "proxyusefdpass", "pubkeyacceptedalgorithms", "pubkeyauthentication", "rekeylimit",
            "refuseconnection", "remotecommand", "remoteforward", "requesttty", "requiredrsasize", "revokedhostkeys",
            "securitykeyprovider", "sendenv", "serveralivecountmax", "serveraliveinterval", "sessiontype", "setenv",
            "stdinnull", "streamlocalbindmask", "streamlocalbindunlink", "stricthostkeychecking", "syslogfacility", "tag",
            "tcpkeepalive", "tunnel", "tunneldevice", "updatehostkeys", "user", "userknownhostsfile", "verifyhostkeydns",
            "versionaddendum", "visualhostkey", "warnweakcrypto", "xauthlocation",
            // accepted by OpenSSH for compatibility
            "pubkeyacceptedkeytypes", "hostbasedkeytypes", "challengeresponseauthentication", "usekeychain");

    /** Keywords OpenSSH removed or ignores now. */
    static final Map<String, String> DEPRECATED = Map.of(
            "protocol", "Protocol is ignored: only SSH protocol 2 exists now.",
            "useroaming", "UseRoaming was removed in OpenSSH 7.2.",
            "rsaauthentication", "RSAAuthentication (SSH protocol 1) was removed; use PubkeyAuthentication.",
            "rhostsrsaauthentication", "RhostsRSAAuthentication (SSH protocol 1) was removed.",
            "compressionlevel", "CompressionLevel (SSH protocol 1) was removed.",
            "cipher", "Cipher (singular, SSH protocol 1) was removed; use Ciphers.",
            "useprivilegedport", "UsePrivilegedPort was removed in OpenSSH 7.5.",
            "dsaauthentication", "DSAAuthentication was removed.");

    /** Keywords whose every occurrence counts, rather than only the first. */
    static final Set<String> MULTI = Set.of("identityfile", "certificatefile", "localforward", "remoteforward", "dynamicforward",
            "sendenv", "setenv", "canonicaldomains", "globalknownhostsfile", "userknownhostsfile", "permitremoteopen");

    /** How ssh capitalises each keyword, for output. */
    private static final Map<String, String> CANONICAL = new LinkedHashMap<>();

    static {
        for (String k : List.of("Host", "Match", "HostName", "User", "Port", "IdentityFile", "IdentitiesOnly", "ProxyJump",
                "ProxyCommand", "ForwardAgent", "LocalForward", "RemoteForward", "DynamicForward", "ServerAliveInterval",
                "ServerAliveCountMax", "AddKeysToAgent", "StrictHostKeyChecking", "UserKnownHostsFile", "CertificateFile",
                "ControlMaster", "ControlPath", "ControlPersist", "Compression", "ForwardX11", "ForwardX11Trusted", "SendEnv",
                "SetEnv", "LogLevel", "ConnectTimeout", "PreferredAuthentications", "PasswordAuthentication", "IdentityAgent",
                "HostKeyAlias", "RequestTTY", "RemoteCommand", "Include", "PubkeyAuthentication", "HashKnownHosts", "UseKeychain")) {
            CANONICAL.put(k.toLowerCase(Locale.ROOT), k);
        }
    }

    public static String canonical(String keyword) {
        return CANONICAL.getOrDefault(keyword.toLowerCase(Locale.ROOT), keyword);
    }

    // ------------------------------------------------------------------ parsing

    public static SshConfig parse(String text) {
        SshConfig c = new SshConfig();
        String[] lines = text.split("\\R", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int n = i + 1;
            String keyword;
            String value;
            int sep = indexOfSeparator(line);
            if (sep < 0) {
                keyword = line;
                value = "";
            } else {
                keyword = line.substring(0, sep);
                value = line.substring(sep).replaceFirst("^\\s*=?\\s*", "");
            }
            String k = keyword.toLowerCase(Locale.ROOT);
            if (k.equals("host") || k.equals("match")) {
                List<String> patterns = SshKeyList.tokenize(value).stream().map(SshConfig::unquote).toList();
                if (patterns.isEmpty()) {
                    c.parseIssues.add(new Issue(n, Severity.ERROR, keyword + " needs at least one pattern."));
                }
                c.blocks.add(new Block(n, k.equals("match"), patterns));
                continue;
            }
            if (value.isEmpty()) {
                c.parseIssues.add(new Issue(n, Severity.ERROR, keyword + " has no value; ssh will refuse to start."));
                continue;
            }
            c.settings.add(new Setting(n, keyword, value, c.blocks.size() - 1));
        }
        return c;
    }

    private static int indexOfSeparator(String line) {
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (Character.isWhitespace(ch) || ch == '=') {
                return i;
            }
        }
        return -1;
    }

    private static String unquote(String s) {
        return s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"") ? s.substring(1, s.length() - 1) : s;
    }

    public List<Block> blocks() {
        return List.copyOf(blocks);
    }

    public List<Setting> settings() {
        return List.copyOf(settings);
    }

    /** The concrete host aliases (Host patterns without wildcards or negation), in order. */
    public List<String> hostAliases() {
        Set<String> out = new LinkedHashSet<>();
        for (Block b : blocks) {
            if (!b.match()) {
                for (String p : b.patterns()) {
                    if (!p.contains("*") && !p.contains("?") && !p.startsWith("!")) {
                        out.add(p);
                    }
                }
            }
        }
        return List.copyOf(out);
    }

    // ------------------------------------------------------------------ checking

    public List<Issue> check() {
        List<Issue> issues = new ArrayList<>(parseIssues);
        Map<String, Integer> seenPatterns = new LinkedHashMap<>();
        int firstCatchAll = -1;
        boolean specificAfterCatchAll = false;
        for (Block b : blocks) {
            if (b.match()) {
                issues.add(new Issue(b.line(), Severity.NOTE, "Match blocks aren't evaluated here, so \"Settings for a host\" ignores them."));
                continue;
            }
            String key = String.join(" ", b.patterns().stream().map(p -> p.toLowerCase(Locale.ROOT)).sorted().toList());
            Integer prev = seenPatterns.putIfAbsent(key, b.line());
            if (prev != null) {
                issues.add(new Issue(b.line(), Severity.WARNING, "Same Host patterns as line " + prev
                        + "; settings both blocks give only take effect from the first."));
            }
            if (b.patterns().contains("*")) {
                if (firstCatchAll < 0) {
                    firstCatchAll = b.line();
                }
            } else if (firstCatchAll >= 0) {
                specificAfterCatchAll = true;
            }
        }
        if (specificAfterCatchAll) {
            issues.add(new Issue(firstCatchAll, Severity.WARNING, "\"Host *\" comes before other Host blocks. ssh uses the first "
                    + "value it finds, so its settings override the later blocks. Move it to the end of the file."));
        }

        Map<String, Integer> seenInBlock = new LinkedHashMap<>();
        int currentBlock = Integer.MIN_VALUE;
        for (Setting s : settings) {
            if (s.block() != currentBlock) {
                seenInBlock.clear();
                currentBlock = s.block();
            }
            String k = s.keyword().toLowerCase(Locale.ROOT);
            if (DEPRECATED.containsKey(k)) {
                issues.add(new Issue(s.line(), Severity.WARNING, DEPRECATED.get(k)));
                continue;
            }
            if (!KEYWORDS.contains(k)) {
                issues.add(new Issue(s.line(), Severity.ERROR, "Unknown keyword \"" + s.keyword() + "\": ssh refuses to start "
                        + "(unless it's listed in IgnoreUnknown)."));
                continue;
            }
            if (!MULTI.contains(k)) {
                Integer prev = seenInBlock.putIfAbsent(k, s.line());
                if (prev != null) {
                    issues.add(new Issue(s.line(), Severity.WARNING, canonical(s.keyword()) + " is already set on line " + prev
                            + "; this one is ignored."));
                }
            }
            issues.addAll(valueIssues(s, k, s.block() >= 0 && blocks.get(s.block()).patterns().contains("*")));
        }
        if (!issues.stream().anyMatch(i -> i.severity() != Severity.NOTE) && !settings.isEmpty()) {
            issues.add(new Issue(0, Severity.NOTE, "No problems found."));
        }
        issues.sort((a, b) -> Integer.compare(a.line(), b.line()));
        return issues;
    }

    private static List<Issue> valueIssues(Setting s, String k, boolean catchAll) {
        List<Issue> out = new ArrayList<>();
        String v = s.value().toLowerCase(Locale.ROOT);
        switch (k) {
            case "stricthostkeychecking" -> {
                if (v.equals("no") || v.equals("off")) {
                    out.add(new Issue(s.line(), Severity.WARNING, "StrictHostKeyChecking no accepts changed host keys without asking, "
                            + "which hides man-in-the-middle attacks. \"accept-new\" only skips the prompt for new hosts."));
                }
            }
            case "userknownhostsfile" -> {
                if (v.equals("/dev/null") || v.equals("none")) {
                    out.add(new Issue(s.line(), Severity.WARNING, "Host keys aren't remembered, so ssh can't notice a host key change."));
                }
            }
            case "forwardagent" -> {
                if (catchAll && (v.equals("yes") || v.startsWith("/") || v.startsWith("$"))) {
                    out.add(new Issue(s.line(), Severity.WARNING, "ForwardAgent for every host lets any server you log in to "
                            + "use your keys while you're connected. Enable it only for hosts you trust, or use ProxyJump."));
                }
            }
            case "port" -> {
                if (!s.value().matches("\\d{1,5}") || Integer.parseInt(s.value()) < 1 || Integer.parseInt(s.value()) > 65535) {
                    out.add(new Issue(s.line(), Severity.ERROR, "Port must be a number from 1 to 65535."));
                }
            }
            case "passwordauthentication", "identitiesonly", "compression", "batchmode", "forwardx11", "hashknownhosts",
                 "pubkeyauthentication", "checkhostip" -> {
                if (!v.equals("yes") && !v.equals("no")) {
                    out.add(new Issue(s.line(), Severity.ERROR, canonical(s.keyword()) + " must be yes or no."));
                }
            }
            case "include" -> out.add(new Issue(s.line(), Severity.NOTE, "Included files aren't read here."));
            case "usekeychain" -> out.add(new Issue(s.line(), Severity.NOTE, "UseKeychain only exists on macOS; elsewhere add "
                    + "\"IgnoreUnknown UseKeychain\" before it, or ssh refuses to start."));
            case "pubkeyacceptedkeytypes", "hostbasedkeytypes" -> out.add(new Issue(s.line(), Severity.NOTE,
                    canonical(s.keyword()) + " is an old name; OpenSSH 8.5+ calls it "
                            + (k.startsWith("pubkey") ? "PubkeyAcceptedAlgorithms." : "HostbasedAcceptedAlgorithms.")));
            case "challengeresponseauthentication" -> out.add(new Issue(s.line(), Severity.NOTE,
                    "ChallengeResponseAuthentication is an old name for KbdInteractiveAuthentication."));
            default -> {
                // nothing to check
            }
        }
        if ((k.equals("identityfile") || k.equals("certificatefile")) && v.contains("\\") && !v.contains(":\\")) {
            out.add(new Issue(s.line(), Severity.WARNING, "Backslashes in a path: use forward slashes, even on Windows."));
        }
        return out;
    }

    // ------------------------------------------------------------------ resolving

    /**
     * The settings ssh would use for {@code host} as typed on the command line: the first value of
     * each keyword from the global section and every matching Host block, in file order (all
     * values, for keywords like IdentityFile). {@code %h} in HostName is replaced by the host.
     */
    public List<Resolved> resolve(String host) {
        Map<String, Resolved> out = new LinkedHashMap<>();
        for (Setting s : settings) {
            if (s.block() >= 0) {
                Block b = blocks.get(s.block());
                if (b.match() || !hostMatches(b.patterns(), host)) {
                    continue;
                }
            }
            String k = s.keyword().toLowerCase(Locale.ROOT);
            if (k.equals("include")) {
                continue;
            }
            String value = k.equals("hostname") ? s.value().replace("%h", host) : s.value();
            Resolved prev = out.get(k);
            if (prev == null) {
                out.put(k, new Resolved(canonical(s.keyword()), new ArrayList<>(List.of(value)), new ArrayList<>(List.of(s.line()))));
            } else if (MULTI.contains(k)) {
                prev.values().add(value);
                prev.lines().add(s.line());
            }
        }
        return List.copyOf(out.values());
    }

    /** Host patterns: any positive pattern matches and no negated one does (case-insensitive). */
    public static boolean hostMatches(List<String> patterns, String host) {
        String h = host.toLowerCase(Locale.ROOT);
        boolean matched = false;
        for (String p : patterns) {
            for (String part : p.split(",")) {
                boolean negate = part.startsWith("!");
                String pat = (negate ? part.substring(1) : part).toLowerCase(Locale.ROOT);
                if (SshKeyList.glob(pat, h)) {
                    if (negate) {
                        return false;
                    }
                    matched = true;
                }
            }
        }
        return matched;
    }

    // ------------------------------------------------------------------ building

    /**
     * A new Host block. Empty fields are left out.
     *
     * @param localForwards entries like {@code 8080 localhost:80}
     */
    public record HostEntry(String alias, String hostName, String user, int port, String identityFile, boolean identitiesOnly,
                            String proxyJump, boolean forwardAgent, List<String> localForwards, int serverAliveInterval,
                            boolean addKeysToAgent) {

        public String toConfig() {
            if (alias == null || alias.isBlank()) {
                throw new IllegalArgumentException("A host alias (the name you'll type after ssh) is required");
            }
            if (alias.strip().contains(" ")) {
                throw new IllegalArgumentException("The alias can't contain spaces");
            }
            if (port < 0 || port > 65535) {
                throw new IllegalArgumentException("Port must be from 1 to 65535");
            }
            StringBuilder sb = new StringBuilder("Host ").append(alias.strip()).append('\n');
            line(sb, "HostName", hostName);
            line(sb, "User", user);
            if (port > 0 && port != 22) {
                line(sb, "Port", String.valueOf(port));
            }
            line(sb, "IdentityFile", identityFile);
            if (identitiesOnly && identityFile != null && !identityFile.isBlank()) {
                line(sb, "IdentitiesOnly", "yes");
            }
            line(sb, "ProxyJump", proxyJump);
            if (forwardAgent) {
                line(sb, "ForwardAgent", "yes");
            }
            for (String f : localForwards) {
                line(sb, "LocalForward", f);
            }
            if (serverAliveInterval > 0) {
                line(sb, "ServerAliveInterval", String.valueOf(serverAliveInterval));
            }
            if (addKeysToAgent) {
                line(sb, "AddKeysToAgent", "yes");
            }
            return sb.toString();
        }

        /** The same connection as a one-off ssh command. */
        public String toCommand() {
            StringBuilder sb = new StringBuilder("ssh");
            if (identityFile != null && !identityFile.isBlank()) {
                sb.append(" -i ").append(shellQuote(identityFile.strip()));
                if (identitiesOnly) {
                    sb.append(" -o IdentitiesOnly=yes");
                }
            }
            if (port > 0 && port != 22) {
                sb.append(" -p ").append(port);
            }
            if (proxyJump != null && !proxyJump.isBlank()) {
                sb.append(" -J ").append(shellQuote(proxyJump.strip()));
            }
            if (forwardAgent) {
                sb.append(" -A");
            }
            for (String f : localForwards) {
                sb.append(" -L ").append(shellQuote(f.strip().replaceFirst("\\s+", ":")));
            }
            if (serverAliveInterval > 0) {
                sb.append(" -o ServerAliveInterval=").append(serverAliveInterval);
            }
            String target = hostName == null || hostName.isBlank() ? alias.strip() : hostName.strip();
            if (user != null && !user.isBlank()) {
                target = user.strip() + "@" + target;
            }
            return sb.append(' ').append(shellQuote(target)).toString();
        }

        private static void line(StringBuilder sb, String keyword, String value) {
            if (value != null && !value.isBlank()) {
                String v = value.strip();
                sb.append("    ").append(keyword).append(' ').append(v.contains(" ") && !v.startsWith("\"") && !keyword.endsWith("Forward")
                        ? "\"" + v + "\"" : v).append('\n');
            }
        }

        private static String shellQuote(String s) {
            return s.matches("[A-Za-z0-9@%+=:,./_~-]+") ? s : "'" + s.replace("'", "'\\''") + "'";
        }
    }

    /**
     * Adds a Host block to a config, before the first {@code Host *} block if there is one (so the
     * catch-all defaults don't override it), otherwise at the end.
     */
    public static String insertHost(String config, String hostBlock) {
        String block = hostBlock.endsWith("\n") ? hostBlock : hostBlock + "\n";
        SshConfig c = parse(config);
        for (Block b : c.blocks) {
            if (!b.match() && b.patterns().equals(List.of("*"))) {
                String[] lines = config.split("\\R", -1);
                int insertAt = b.line() - 1;
                // keep comments that sit right above "Host *" with it
                while (insertAt > 0 && lines[insertAt - 1].strip().startsWith("#")) {
                    insertAt--;
                }
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < insertAt; i++) {
                    sb.append(lines[i]).append('\n');
                }
                sb.append(block).append('\n');
                for (int i = insertAt; i < lines.length; i++) {
                    sb.append(lines[i]);
                    if (i < lines.length - 1) {
                        sb.append('\n');
                    }
                }
                return sb.toString();
            }
        }
        String base = config.isEmpty() || config.endsWith("\n\n") ? config : config.endsWith("\n") ? config + "\n" : config + "\n\n";
        return config.isBlank() ? block : base + block;
    }
}
