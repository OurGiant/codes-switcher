package com.ourgiant.crypt.crypto.ssh;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads a pasted {@code .pub} file, {@code authorized_keys} file or {@code known_hosts} file
 * line by line, telling apart key options (authorized_keys) and host patterns (known_hosts) in
 * front of the key, and checks which known_hosts lines match a host, hashed entries included.
 */
public final class SshKeyList {

    /** What the text in front of a key was. */
    public enum Kind { PUBLIC_KEY, AUTHORIZED_KEY, KNOWN_HOST }

    /**
     * One non-blank, non-comment line.
     *
     * @param prefix  authorized_keys options or known_hosts host patterns, or ""
     * @param marker  "@cert-authority" or "@revoked" on a known_hosts line, or ""
     * @param key     null when {@code error} is set
     */
    public record Entry(int line, Kind kind, String marker, String prefix, SshPublicKey key, List<String> warnings, String error) {

        public boolean ok() {
            return error == null;
        }
    }

    private static final Set<String> FLAG_OPTIONS = Set.of("agent-forwarding", "cert-authority", "no-agent-forwarding",
            "no-port-forwarding", "no-pty", "no-user-rc", "no-x11-forwarding", "port-forwarding", "pty", "restrict", "user-rc",
            "x11-forwarding", "no-touch-required", "verify-required", "touch-required");
    private static final Set<String> VALUE_OPTIONS = Set.of("command", "environment", "expiry-time", "from", "permitlisten",
            "permitopen", "principals", "tunnel");
    private static final Pattern KEY_TYPE = Pattern.compile("(ssh|ecdsa|sk|rsa)-[A-Za-z0-9@._-]+");
    private static final SecureRandom RANDOM = new SecureRandom();

    private SshKeyList() {
    }

    public static List<Entry> parse(String text) {
        List<Entry> out = new ArrayList<>();
        Map<SshPublicKey, Integer> firstSeen = new HashMap<>();
        String[] lines = text.split("\\R", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            Entry e = parseLine(i + 1, line);
            if (e.ok()) {
                Integer prev = firstSeen.putIfAbsent(e.key(), e.line());
                if (prev != null && e.kind() != Kind.KNOWN_HOST) {
                    e.warnings().add("Same key as line " + prev + ".");
                }
            }
            out.add(e);
        }
        return out;
    }

    static Entry parseLine(int lineNo, String line) {
        List<String> tokens = tokenize(line);
        String firstError = null;
        for (int i = 0; i + 1 < tokens.size() && i <= 2; i++) {
            if (!KEY_TYPE.matcher(tokens.get(i)).matches()) {
                continue;
            }
            SshPublicKey key;
            try {
                key = SshPublicKey.parseLine(tokens.get(i) + " " + tokens.get(i + 1));
            } catch (SshFormatException ex) {
                firstError = firstError == null ? ex.getMessage() : firstError;
                continue;
            }
            String comment = String.join(" ", tokens.subList(i + 2, tokens.size()));
            key = new SshPublicKey(key.type(), key.blob(), comment);
            List<String> before = tokens.subList(0, i);
            return classify(lineNo, before, key);
        }
        return new Entry(lineNo, Kind.PUBLIC_KEY, "", "", null, new ArrayList<>(),
                firstError != null ? firstError : "No SSH public key found on this line");
    }

    private static Entry classify(int lineNo, List<String> before, SshPublicKey key) {
        List<String> warnings = new ArrayList<>(key.warnings());
        if (before.isEmpty()) {
            return new Entry(lineNo, Kind.PUBLIC_KEY, "", "", key, warnings, null);
        }
        String marker = "";
        List<String> rest = before;
        if (before.getFirst().startsWith("@")) {
            marker = before.getFirst();
            rest = before.subList(1, before.size());
            if (!marker.equals("@cert-authority") && !marker.equals("@revoked")) {
                warnings.add("Unknown marker " + marker + " (expected @cert-authority or @revoked).");
            }
        }
        if (rest.size() != 1) {
            return new Entry(lineNo, Kind.KNOWN_HOST, marker, String.join(" ", rest), null, warnings,
                    "Expected one field before the key");
        }
        String prefix = rest.getFirst();
        if (marker.isEmpty() && looksLikeOptions(prefix)) {
            warnings.addAll(optionWarnings(prefix));
            return new Entry(lineNo, Kind.AUTHORIZED_KEY, "", prefix, key, warnings, null);
        }
        return new Entry(lineNo, Kind.KNOWN_HOST, marker, prefix, key, warnings, null);
    }

    private static boolean looksLikeOptions(String prefix) {
        if (prefix.startsWith("|1|")) {
            return false;
        }
        for (String opt : splitOptions(prefix)) {
            if (isKnownOption(optionName(opt))) {
                return true;
            }
        }
        return prefix.contains("=");
    }

    private static boolean isKnownOption(String name) {
        return FLAG_OPTIONS.contains(name) || VALUE_OPTIONS.contains(name);
    }

    private static String optionName(String opt) {
        int eq = opt.indexOf('=');
        return (eq < 0 ? opt : opt.substring(0, eq)).toLowerCase(Locale.ROOT);
    }

    private static List<String> optionWarnings(String options) {
        List<String> w = new ArrayList<>();
        for (String opt : splitOptions(options)) {
            String name = optionName(opt);
            if (!isKnownOption(name)) {
                w.add("Unknown option \"" + name + "\": sshd will reject this line.");
            } else if (VALUE_OPTIONS.contains(name) && (!opt.contains("=\"") || !opt.endsWith("\""))) {
                w.add("Option " + name + " needs a double-quoted value, e.g. " + name + "=\"…\".");
            } else if (name.equals("environment")) {
                w.add("environment= only works if the server sets PermitUserEnvironment.");
            }
        }
        return w;
    }

    /** Splits {@code a,b="x,y",c} on commas outside quotes. */
    static List<String> splitOptions(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '\\' && quoted && i + 1 < s.length()) {
                cur.append(ch).append(s.charAt(++i));
            } else if (ch == '"') {
                quoted = !quoted;
                cur.append(ch);
            } else if (ch == ',' && !quoted) {
                out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(ch);
            }
        }
        out.add(cur.toString());
        return out;
    }

    /** Splits on whitespace outside double quotes (authorized_keys options may contain quoted spaces). */
    static List<String> tokenize(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '\\' && quoted && i + 1 < line.length()) {
                cur.append(ch).append(line.charAt(++i));
            } else if (ch == '"') {
                quoted = !quoted;
                cur.append(ch);
            } else if (Character.isWhitespace(ch) && !quoted) {
                if (!cur.isEmpty()) {
                    out.add(cur.toString());
                    cur.setLength(0);
                }
            } else {
                cur.append(ch);
            }
        }
        if (!cur.isEmpty()) {
            out.add(cur.toString());
        }
        return out;
    }

    // ------------------------------------------------------------------ known_hosts

    /** How a host is written in known_hosts: {@code host}, or {@code [host]:port} when the port isn't 22. */
    public static String hostKey(String host, int port) {
        String h = host.strip().toLowerCase(Locale.ROOT);
        return port == 22 ? h : "[" + h + "]:" + port;
    }

    /**
     * Whether a known_hosts host field matches: comma-separated names with {@code *}/{@code ?}
     * wildcards, {@code !negated} patterns, or one hashed {@code |1|salt|hash} entry.
     */
    public static boolean hostMatches(String hostField, String host, int port) {
        String target = hostKey(host, port);
        if (hostField.startsWith("|1|")) {
            return hashedMatches(hostField, target);
        }
        boolean matched = false;
        for (String pattern : hostField.split(",")) {
            boolean negate = pattern.startsWith("!");
            String p = (negate ? pattern.substring(1) : pattern).toLowerCase(Locale.ROOT);
            if (glob(p, target)) {
                if (negate) {
                    return false;
                }
                matched = true;
            }
        }
        return matched;
    }

    /** A hashed host field, as {@code ssh-keygen -H} or {@code HashKnownHosts yes} writes it. */
    public static String hashHost(String host, int port) {
        byte[] salt = new byte[20];
        RANDOM.nextBytes(salt);
        return hashHost(hostKey(host, port), salt);
    }

    static String hashHost(String target, byte[] salt) {
        Base64.Encoder b64 = Base64.getEncoder();
        return "|1|" + b64.encodeToString(salt) + "|" + b64.encodeToString(hmacSha1(salt, target));
    }

    /** A known_hosts line for this host and key. */
    public static String knownHostsLine(String host, int port, SshPublicKey key, boolean hashed) {
        if (host == null || host.isBlank() || host.strip().contains(" ")) {
            throw new IllegalArgumentException("Enter a host name or IP address");
        }
        String field = hashed ? hashHost(host, port) : hostKey(host, port);
        return field + " " + key.type() + " " + Base64.getEncoder().encodeToString(key.blob());
    }

    private static boolean hashedMatches(String field, String target) {
        String[] parts = field.split("\\|");
        if (parts.length != 4) {
            return false;
        }
        try {
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] hash = Base64.getDecoder().decode(parts[3]);
            return MessageDigest.isEqual(hash, hmacSha1(salt, target));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static byte[] hmacSha1(byte[] salt, String target) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(salt, "HmacSHA1"));
            return mac.doFinal(target.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** {@code *} and {@code ?} wildcards, nothing else special. */
    static boolean glob(String pattern, String text) {
        int p = 0;
        int t = 0;
        int star = -1;
        int mark = 0;
        while (t < text.length()) {
            if (p < pattern.length() && (pattern.charAt(p) == '?' || pattern.charAt(p) == text.charAt(t))) {
                p++;
                t++;
            } else if (p < pattern.length() && pattern.charAt(p) == '*') {
                star = p++;
                mark = t;
            } else if (star >= 0) {
                p = star + 1;
                t = ++mark;
            } else {
                return false;
            }
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') {
            p++;
        }
        return p == pattern.length();
    }
}
