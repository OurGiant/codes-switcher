package com.ourgiant.crypt;

import com.ourgiant.crypt.crypto.ssh.OpenSshPrivateKey;
import com.ourgiant.crypt.crypto.ssh.PuttyKey;
import com.ourgiant.crypt.crypto.ssh.SshCertificates;
import com.ourgiant.crypt.crypto.ssh.SshFormatException;
import com.ourgiant.crypt.crypto.ssh.SshKeyList;
import com.ourgiant.crypt.crypto.ssh.SshKeys;
import com.ourgiant.crypt.crypto.ssh.SshKeys.KeyType;
import com.ourgiant.crypt.crypto.ssh.SshPublicKey;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;

/**
 * The SSH screens: generate OpenSSH key pairs, inspect keys and whole authorized_keys /
 * known_hosts files, and convert keys between formats or change a key's passphrase. All the
 * format work is in {@code crypto.ssh}; this class is Swing wiring only. History keeps public
 * keys and fingerprints, never private keys or passphrases.
 */
final class SshPanels {

    static final String GENERATOR = "SSH Key Generator";
    static final String INSPECTOR = "SSH Key Inspector";
    static final String CONVERTER = "SSH Key Converter";
    static final String SIGNER = "SSH Certificate Signer";
    static final String CONFIG = "SSH Config";

    private static final long MAX_FILE = 1024 * 1024;

    private SshPanels() {
    }

    static List<ScreenHost.Screen> create(ScreenHost host) {
        InspectorPanel inspector = new InspectorPanel();
        Runnable showInspector = () -> {
            if (host != null) {
                host.showScreen(INSPECTOR);
            }
        };
        return List.of(new ScreenHost.Screen(GENERATOR, new GeneratorPanel(text -> {
                    inspector.inspect(text);
                    showInspector.run();
                })),
                new ScreenHost.Screen(INSPECTOR, inspector),
                new ScreenHost.Screen(CONVERTER, new ConverterPanel()),
                new ScreenHost.Screen(SIGNER, new SshCertificatePanel(text -> {
                    inspector.inspect(text);
                    showInspector.run();
                })),
                new ScreenHost.Screen(CONFIG, new SshConfigPanel()));
    }

    // ------------------------------------------------------------------ Generator

    static final class GeneratorPanel extends JPanel {
        final JComboBox<KeyType> typeBox = new JComboBox<>(KeyType.values());
        final JTextField commentField = new JTextField(defaultComment(), 28);
        final JPasswordField passField = new JPasswordField(20);
        final JPasswordField repeatField = new JPasswordField(20);
        final JTextField commandField = new JTextField(72);
        final JComboBox<SshKeys.PrivateFormat> formatBox = new JComboBox<>(SshKeys.PrivateFormat.values());
        final JTextArea publicArea = output(4);
        final JTextArea privateArea = output(10);
        final JTextArea fingerprintArea = output(10);
        final JTabbedPane outputs = new JTabbedPane();
        final JButton generateButton = new JButton("Generate");
        final JButton saveButton = new JButton("Save Key Files…");
        final JButton inspectButton = new JButton("Open in Inspector");
        final JTextArea status = Ui.status();

        private KeyType generatedType;
        private SshKeys.PrivateFormat generatedFormat = SshKeys.PrivateFormat.OPENSSH;

        GeneratorPanel(java.util.function.Consumer<String> openInInspector) {
            super(Ui.border(8, 8));
            setBorder(Ui.pad(10, 10, 10, 10));
            commandField.setEditable(false);
            Ui.mono(commandField);
            commandField.setToolTipText("The OpenSSH command that makes the same kind of key");
            commentField.setToolTipText("Usually user@host, so you can tell keys apart in authorized_keys");
            passField.setToolTipText("Optional but recommended: protects the private key file (bcrypt, 16 rounds + AES-256)");

            Form f = new Form("Settings");
            f.row("Key type:", typeBox);
            f.row("Comment:", commentField);
            f.row("Passphrase:", passField);
            f.row("Repeat:", repeatField);
            f.row("Private key as:", formatBox);
            f.row("Same as:", commandField);

            outputs.addTab("Public Key", new JScrollPane(publicArea));
            outputs.addTab("Private Key", new JScrollPane(privateArea));
            outputs.addTab("Fingerprint", new JScrollPane(fingerprintArea));

            JButton copy = new JButton("Copy Shown");
            JPanel buttons = Ui.actions(generateButton, inspectButton, saveButton, copy);
            saveButton.setEnabled(false);
            inspectButton.setEnabled(false);

            JPanel south = new JPanel(Ui.border(6, 6));
            south.add(status, BorderLayout.CENTER);
            south.add(buttons, BorderLayout.EAST);
            south.add(note("Put the public key in the server's ~/.ssh/authorized_keys (ssh-copy-id does this). "
                    + "Keys are made on this computer and never leave it; the private key file is saved readable only by you."),
                    BorderLayout.SOUTH);

            JPanel top = new JPanel(new BorderLayout());
            top.add(f, BorderLayout.WEST);
            add(top, BorderLayout.NORTH);
            add(outputs, BorderLayout.CENTER);
            add(south, BorderLayout.SOUTH);

            typeBox.addActionListener(e -> updateCommand());
            onChange(commentField, this::updateCommand);
            onChange(passField, this::updateCommand);
            generateButton.addActionListener(e -> generate());
            copy.addActionListener(e -> copyShown(outputs));
            saveButton.addActionListener(e -> save());
            inspectButton.addActionListener(e -> openInInspector.accept(publicArea.getText()));
            updateCommand();
        }

        private void updateCommand() {
            commandField.setText(SshKeys.sshKeygenCommand((KeyType) typeBox.getSelectedItem(), commentField.getText().strip(),
                    passField.getPassword().length > 0));
            commandField.setCaretPosition(0);
        }

        void generate() {
            char[] p1 = passField.getPassword();
            char[] p2 = repeatField.getPassword();
            if (!Arrays.equals(p1, p2)) {
                Arrays.fill(p1, '\0');
                Arrays.fill(p2, '\0');
                status.setText("The passphrases don't match.");
                return;
            }
            Arrays.fill(p2, '\0');
            KeyType type = (KeyType) typeBox.getSelectedItem();
            SshKeys.PrivateFormat format = (SshKeys.PrivateFormat) formatBox.getSelectedItem();
            boolean withPassphrase = p1.length > 0;
            String comment = commentField.getText().strip();
            generateButton.setEnabled(false);
            status.setText(type.toString().startsWith("RSA") ? "Generating (RSA takes a few seconds)…" : "Generating…");
            setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
            new SwingWorker<String[], Void>() {
                @Override
                protected String[] doInBackground() throws Exception {
                    try {
                        KeyPair kp = SshKeys.generate(type);
                        SshPublicKey pub = SshPublicKey.of(kp.getPublic(), comment);
                        String priv = SshKeys.writePrivateKey(kp, comment, p1, format);
                        return new String[]{pub.toLine(), priv, fingerprintReport(pub)};
                    } finally {
                        Arrays.fill(p1, '\0');
                    }
                }

                @Override
                protected void done() {
                    generateButton.setEnabled(true);
                    setCursor(null);
                    try {
                        String[] r = get();
                        publicArea.setText(r[0]);
                        privateArea.setText(r[1]);
                        fingerprintArea.setText(r[2]);
                        for (JTextArea a : List.of(publicArea, privateArea, fingerprintArea)) {
                            a.setCaretPosition(0);
                        }
                        generatedType = type;
                        generatedFormat = format;
                        outputs.setSelectedIndex(0);
                        saveButton.setEnabled(true);
                        inspectButton.setEnabled(true);
                        status.setText(withPassphrase ? "Done. The private key is protected by your passphrase."
                                : "Done. No passphrase: anyone who gets the private key file can use it.");
                        SessionHistory.global().record(GENERATOR, "Generate " + type, comment, r[0], null);
                    } catch (ExecutionException ex) {
                        status.setText("Couldn't generate: " + ex.getCause().getMessage());
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                }
            }.execute();
        }

        private void save() {
            File sshDir = new File(System.getProperty("user.home"), ".ssh");
            JFileChooser chooser = new JFileChooser(sshDir.isDirectory() ? sshDir : sshDir.getParentFile());
            chooser.setDialogTitle("Save private key (the public key goes next to it, with .pub)");
            chooser.setSelectedFile(new File(chooser.getCurrentDirectory(), generatedType.defaultFileName + generatedFormat.extension));
            if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
                return;
            }
            Path priv = chooser.getSelectedFile().toPath();
            String base = priv.getFileName().toString();
            if (base.endsWith(".ppk")) {
                base = base.substring(0, base.length() - 4);
            }
            Path pub = priv.resolveSibling(base + ".pub");
            if (Files.exists(priv) || Files.exists(pub)) {
                int ok = JOptionPane.showConfirmDialog(this, priv.getFileName() + " or its .pub already exists. Replace both?",
                        GENERATOR, JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
                if (ok != JOptionPane.YES_OPTION) {
                    return;
                }
            }
            try {
                writeOwnerOnly(priv, privateArea.getText());
                Files.writeString(pub, publicArea.getText().strip() + "\n", StandardCharsets.UTF_8);
                status.setText("Saved " + priv + " and " + pub.getFileName());
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "Couldn't save: " + ex.getMessage(), GENERATOR, JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /** Asks where to save a private key and writes it readable only by its owner. */
    static void savePrivateKey(Component parent, String content, String suggestedName, JTextArea status) {
        File sshDir = new File(System.getProperty("user.home"), ".ssh");
        JFileChooser chooser = new JFileChooser(sshDir.isDirectory() ? sshDir : null);
        chooser.setFileHidingEnabled(false);
        chooser.setSelectedFile(new File(chooser.getCurrentDirectory(), suggestedName));
        if (chooser.showSaveDialog(parent) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path p = chooser.getSelectedFile().toPath();
        if (Files.exists(p) && JOptionPane.showConfirmDialog(parent, p.getFileName() + " exists. Replace it?", "SSH",
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            writeOwnerOnly(p, content);
            status.setText("Saved " + p + " (readable only by you)");
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(parent, "Couldn't save: " + ex.getMessage(), "SSH", JOptionPane.ERROR_MESSAGE);
        }
    }

    /** Writes a file only its owner can read (ssh refuses private keys others can read). */
    static void writeOwnerOnly(Path path, String content) throws IOException {
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        boolean posix = path.toAbsolutePath().getFileSystem().supportedFileAttributeViews().contains("posix");
        if (!posix) {
            Files.write(path, bytes);
            return;
        }
        Files.deleteIfExists(path);
        try {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (FileAlreadyExistsException e) {
            throw new IOException(path + " appeared while saving; not overwriting it", e);
        }
        Files.write(path, bytes, StandardOpenOption.TRUNCATE_EXISTING);
    }

    // ------------------------------------------------------------------ Inspector

    static final class InspectorPanel extends JPanel {
        final JTextArea input = mono(10);
        final JTextArea output = output(14);
        final JTextField hostField = new JTextField(30);
        final JSpinner portSpinner = new JSpinner(new SpinnerNumberModel(22, 1, 65535, 1));
        final JCheckBox artBox = new JCheckBox("Show randomart", true);
        final JButton inspectButton = new JButton("Inspect");
        final JTextArea status = Ui.status();

        InspectorPanel() {
            super(Ui.border(8, 8));
            setBorder(Ui.pad(10, 10, 10, 10));
            input.setLineWrap(false);
            input.putClientProperty("JTextField.placeholderText",
                    "Paste a .pub key, an authorized_keys or known_hosts file, an SSH certificate, or an OpenSSH or PuTTY private key");
            hostField.putClientProperty("JTextField.placeholderText", "Optional: check which known_hosts lines match");
            portSpinner.setEditor(new JSpinner.NumberEditor(portSpinner, "#"));

            JPanel options = new JPanel(Ui.row(FlowLayout.LEFT, 6, 0));
            options.add(new JLabel("Host:"));
            options.add(hostField);
            options.add(new JLabel("Port:"));
            options.add(portSpinner);
            options.add(artBox);

            JButton open = new JButton("Open File…");

            JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, titled("Keys", input), titled("Report", output));
            split.setResizeWeight(0.4);
            add(options, BorderLayout.NORTH);
            add(split, BorderLayout.CENTER);
            JPanel south = new JPanel(Ui.border(6, 6));
            south.add(status, BorderLayout.CENTER);
            south.add(Ui.actions(inspectButton, open), BorderLayout.EAST);
            south.add(note("Compare fingerprints with what ssh shows on first connect, or with the server's own "
                    + "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub."), BorderLayout.SOUTH);
            add(south, BorderLayout.SOUTH);

            inspectButton.addActionListener(e -> inspect(input.getText()));
            hostField.addActionListener(e -> inspect(input.getText()));
            artBox.addActionListener(e -> {
                if (!input.getText().isBlank()) {
                    inspect(input.getText());
                }
            });
            open.addActionListener(e -> openFile(this, input).ifPresent(this::inspect));
        }

        void inspect(String text) {
            if (!text.equals(input.getText())) {
                input.setText(text);
                input.setCaretPosition(0);
            }
            if (text.isBlank()) {
                status.setText("Paste a key first.");
                return;
            }
            String report;
            try {
                report = report(text, hostField.getText().strip(), (Integer) portSpinner.getValue(), artBox.isSelected());
                status.setText(" ");
            } catch (SshFormatException ex) {
                report = "";
                status.setText(ex.getMessage());
            }
            output.setText(report);
            output.setCaretPosition(0);
            if (!report.isEmpty()) {
                String first = text.strip().lines().findFirst().orElse("");
                SessionHistory.global().record(INSPECTOR, "Inspect", text.contains("PRIVATE KEY") ? first : text, report,
                        text.contains("PRIVATE KEY") ? null : () -> inspect(text));
            }
        }
    }

    /** The Inspector's report. Package-private for tests. */
    static String report(String text, String host, int port, boolean art) {
        StringBuilder sb = new StringBuilder();
        if (PuttyKey.looksLikePpk(text)) {
            PuttyKey.Info info = PuttyKey.info(text);
            sb.append("PuTTY private key (.ppk version ").append(info.version()).append(")\n");
            field(sb, "Passphrase", info.encryption().equals("none") ? "none (anyone with the file can use it)"
                    : "yes (" + info.encryption() + (info.version() == 3 ? ", Argon2id" : ", SHA-1 key derivation: weak, re-save as v3") + ")");
            keyDetails(sb, info.publicKey(), art);
            field(sb, "Public key", info.publicKey().toLine());
            return sb.toString();
        }
        if (OpenSshPrivateKey.looksLikeKey(text)) {
            SshPublicKey pub = OpenSshPrivateKey.publicKeyOf(text);
            String cipher = OpenSshPrivateKey.cipherName(text);
            sb.append("OpenSSH private key\n");
            field(sb, "Passphrase", cipher.equals("none") ? "none (anyone with the file can use it)" : "yes (" + cipher + ", bcrypt)");
            keyDetails(sb, pub, art);
            field(sb, "Public key", pub.toLine());
            return sb.toString();
        }
        if (!text.contains("ssh-") && !text.contains("ecdsa-") && !text.contains("sk-")) {
            // PEM, RFC 4716 and certificates: show the key they hold.
            SshKeys.Found found = SshKeys.readPublicKey(text);
            sb.append(switch (found.source()) {
                case RFC4716 -> "RFC 4716 (SSH2) public key\n";
                case PEM_PUBLIC_KEY -> "PEM public key\n";
                case X509_CERTIFICATE -> "X.509 certificate's public key\n";
                default -> "Public key\n";
            });
            keyDetails(sb, found.key(), art);
            field(sb, "As OpenSSH", found.key().toLine());
            return sb.toString();
        }
        List<SshKeyList.Entry> entries = SshKeyList.parse(text);
        if (entries.isEmpty()) {
            throw new SshFormatException("No keys found");
        }
        long ok = entries.stream().filter(SshKeyList.Entry::ok).count();
        sb.append(ok).append(ok == 1 ? " key" : " keys");
        if (ok != entries.size()) {
            sb.append(", ").append(entries.size() - ok).append(" line").append(entries.size() - ok == 1 ? "" : "s").append(" with errors");
        }
        sb.append("\n");
        for (SshKeyList.Entry e : entries) {
            sb.append("\nLine ").append(e.line()).append(" · ").append(switch (e.kind()) {
                case PUBLIC_KEY -> "public key";
                case AUTHORIZED_KEY -> "authorized_keys entry";
                case KNOWN_HOST -> "known_hosts entry";
            }).append('\n');
            if (!e.ok()) {
                sb.append("  ✗ ").append(e.error()).append('\n');
                continue;
            }
            if (!e.marker().isEmpty()) {
                field(sb, "Marker", e.marker());
            }
            if (e.kind() == SshKeyList.Kind.AUTHORIZED_KEY) {
                field(sb, "Options", e.prefix());
            } else if (e.kind() == SshKeyList.Kind.KNOWN_HOST) {
                field(sb, "Hosts", e.prefix().startsWith("|1|") ? "(hashed) " + e.prefix() : e.prefix());
            }
            keyDetails(sb, e.key(), art && entries.size() <= 3);
            for (String w : e.warnings()) {
                if (!e.key().warnings().contains(w)) {
                    sb.append("  ⚠ ").append(w).append('\n');
                }
            }
        }
        if (!host.isEmpty()) {
            sb.append("\nHost check: ").append(SshKeyList.hostKey(host, port)).append('\n');
            boolean any = false;
            for (SshKeyList.Entry e : entries) {
                if (e.ok() && e.kind() == SshKeyList.Kind.KNOWN_HOST && SshKeyList.hostMatches(e.prefix(), host, port)) {
                    any = true;
                    sb.append("  line ").append(e.line()).append(": ").append(e.key().displayType()).append(' ')
                            .append(e.key().sha256Fingerprint())
                            .append(e.marker().equals("@revoked") ? "  (REVOKED: ssh will refuse this key)"
                                    : e.marker().equals("@cert-authority") ? "  (CA for host certificates)" : "")
                            .append('\n');
                }
            }
            if (!any) {
                sb.append("  No known_hosts line matches; ssh would ask you to confirm the host key.\n");
            }
        }
        return sb.toString();
    }

    private static void keyDetails(StringBuilder sb, SshPublicKey k, boolean art) {
        field(sb, "Type", k.displayType() + (k.bits() > 0 ? " " + k.bits() + " bits" : "") + "  (" + k.type() + ")");
        if (!k.comment().isBlank()) {
            field(sb, "Comment", k.comment());
        }
        if (!k.detail().isEmpty()) {
            field(sb, "Detail", k.detail());
        }
        field(sb, "SHA256", k.sha256Fingerprint().substring(7));
        field(sb, "MD5", k.md5Fingerprint().substring(4));
        k.certificate().ifPresent(c -> {
            field(sb, "Cert type", c.hostCert() ? "host certificate" : "user certificate");
            field(sb, "Key ID", c.keyId());
            field(sb, "Serial", Long.toUnsignedString(c.serial()));
            field(sb, "Principals", c.principals().isEmpty() ? "(any)" : String.join(", ", c.principals()));
            field(sb, "Valid", c.validity());
            if (!c.criticalOptions().isEmpty()) {
                field(sb, "Critical", String.join(", ", c.criticalOptions()));
            }
            if (!c.extensions().isEmpty()) {
                field(sb, "Extensions", String.join(", ", c.extensions()));
            }
            field(sb, "Signed by", c.signingKey().displayType() + " " + c.signingKey().sha256Fingerprint());
            field(sb, "Signature", SshCertificates.verify(k)
                    ? "valid (" + SshCertificates.signatureAlgorithm(k) + "), so this CA really issued it"
                    : "INVALID: the certificate was altered or the signature is broken");
        });
        for (String w : k.warnings()) {
            sb.append("  ⚠ ").append(w).append('\n');
        }
        if (art) {
            for (String line : k.randomArt().split("\n")) {
                sb.append("  ").append(line).append('\n');
            }
        }
    }

    private static void field(StringBuilder sb, String name, String value) {
        sb.append("  ").append(String.format("%-12s", name + ":")).append(value).append('\n');
    }

    static String fingerprintReport(SshPublicKey k) {
        return k.sha256Fingerprint() + "\n" + k.md5Fingerprint() + "\n\n" + k.randomArt();
    }

    // ------------------------------------------------------------------ Converter

    static final class ConverterPanel extends JPanel {
        final JTextArea input = mono(8);
        final JTextField commentField = new JTextField(28);
        final JTextField hostField = new JTextField(22);
        final JSpinner portSpinner = new JSpinner(new SpinnerNumberModel(22, 1, 65535, 1));
        final JCheckBox hashBox = new JCheckBox("Hash host name", true);
        final JTextArea openSshArea = output(6);
        final JTextArea rfcArea = output(6);
        final JTextArea pemArea = output(6);
        final JTextArea knownHostsArea = output(6);
        final JTextArea privateArea = output(6);
        final JTabbedPane outputs = new JTabbedPane();
        final JPasswordField oldPass = new JPasswordField(12);
        final JPasswordField newPass = new JPasswordField(12);
        final JPasswordField repeatPass = new JPasswordField(12);
        final JButton convertButton = new JButton("Convert");
        final JComboBox<SshKeys.PrivateFormat> formatBox = new JComboBox<>(SshKeys.PrivateFormat.values());
        final JButton repassButton = new JButton("Convert Private Key");
        final JButton savePrivateButton = new JButton("Save Private Key…");
        final JTextArea status = Ui.status();
        private SshKeys.PrivateFormat savedFormat;

        ConverterPanel() {
            super(Ui.border(8, 8));
            setBorder(Ui.pad(10, 10, 10, 10));
            input.setLineWrap(false);
            input.putClientProperty("JTextField.placeholderText",
                    "Paste a public key (OpenSSH, SSH2/RFC 4716, PEM, X.509 certificate) or a private key (OpenSSH or PuTTY .ppk)");
            commentField.putClientProperty("JTextField.placeholderText", "Keep the key's own comment");
            hostField.putClientProperty("JTextField.placeholderText", "For a known_hosts line");
            portSpinner.setEditor(new JSpinner.NumberEditor(portSpinner, "#"));
            hashBox.setToolTipText("Store the host name as an HMAC, like HashKnownHosts yes, so the file doesn't list your servers");

            JPanel hostRow = new JPanel(Ui.row(FlowLayout.LEFT, 6, 0));
            hostRow.add(hostField);
            hostRow.add(new JLabel("Port:"));
            hostRow.add(portSpinner);
            hostRow.add(hashBox);
            Form f = new Form("Public key output");
            f.row("Comment:", commentField);
            f.row("Host:", hostRow);

            JPanel passRow = new JPanel(Ui.row(FlowLayout.LEFT, 6, 0));
            passRow.add(new JLabel("Current:"));
            passRow.add(oldPass);
            passRow.add(new JLabel("New:"));
            passRow.add(newPass);
            passRow.add(new JLabel("Repeat:"));
            passRow.add(repeatPass);
            JPanel formatRow = new JPanel(Ui.row(FlowLayout.LEFT, 6, 0));
            formatRow.add(new JLabel("Save as:"));
            formatRow.add(formatBox);
            formatRow.add(repassButton);
            JPanel passRows = new JPanel(Ui.grid(2, 1, 0, 4));
            passRows.add(passRow);
            passRows.add(formatRow);
            JPanel passBox = new JPanel(Ui.border(0, 6));
            passBox.setBorder(new TitledBorder("Private key: change passphrase or format (like ssh-keygen -p or PuTTYgen)"));
            passBox.add(passRows, BorderLayout.CENTER);
            passBox.add(note("Reads OpenSSH and PuTTY .ppk keys. Leave New empty for no passphrase. "
                    + "The comment above, if set, replaces the key's comment."), BorderLayout.SOUTH);

            JPanel settings = new JPanel(Ui.border(0, 6));
            settings.add(f, BorderLayout.NORTH);
            settings.add(passBox, BorderLayout.SOUTH);

            outputs.addTab("OpenSSH", new JScrollPane(openSshArea));
            outputs.addTab("SSH2 (RFC 4716)", new JScrollPane(rfcArea));
            outputs.addTab("PEM", new JScrollPane(pemArea));
            outputs.addTab("known_hosts", new JScrollPane(knownHostsArea));
            outputs.addTab("Private Key", new JScrollPane(privateArea));

            JButton open = new JButton("Open File…");
            JButton copy = new JButton("Copy Shown");
            JPanel buttons = Ui.actions(convertButton, savePrivateButton, copy, open);
            savePrivateButton.setEnabled(false);

            JPanel north = new JPanel(Ui.border(0, 6));
            north.add(titled("Key", input), BorderLayout.CENTER);
            north.add(settings, BorderLayout.SOUTH);
            JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, north, outputs);
            split.setResizeWeight(0.55);
            add(split, BorderLayout.CENTER);
            JPanel south = new JPanel(Ui.border(6, 6));
            south.add(status, BorderLayout.CENTER);
            south.add(buttons, BorderLayout.EAST);
            add(south, BorderLayout.SOUTH);

            convertButton.addActionListener(e -> convert());
            hostField.addActionListener(e -> convert());
            hashBox.addActionListener(e -> {
                if (!input.getText().isBlank()) {
                    convert();
                }
            });
            repassButton.addActionListener(e -> changePassphrase());
            savePrivateButton.addActionListener(e -> savePrivateKey(this, privateArea.getText(),
                    "id_key" + (savedFormat == null ? "" : savedFormat.extension), status));
            copy.addActionListener(e -> copyShown(outputs));
            open.addActionListener(e -> openFile(this, input).ifPresent(t -> convert()));
        }

        void convert() {
            try {
                SshKeys.Found found = SshKeys.readPublicKey(input.getText());
                SshPublicKey k = found.key();
                String comment = commentField.getText().strip();
                if (!comment.isEmpty()) {
                    k = new SshPublicKey(k.type(), k.blob(), comment);
                }
                openSshArea.setText(k.toLine());
                rfcArea.setText(k.toRfc4716());
                pemArea.setText(k.javaKey().isPresent() ? k.toPem() : "(" + k.displayType() + " keys have no PEM form)");
                String host = hostField.getText().strip();
                knownHostsArea.setText(host.isEmpty() ? "Enter a host above to make a known_hosts line."
                        : SshKeyList.knownHostsLine(host, (Integer) portSpinner.getValue(), k, hashBox.isSelected()));
                for (JTextArea a : List.of(openSshArea, rfcArea, pemArea, knownHostsArea)) {
                    a.setCaretPosition(0);
                }
                if (outputs.getSelectedIndex() == 4) {
                    outputs.setSelectedIndex(0);
                }
                status.setText(k.displayType() + " " + k.sha256Fingerprint() + " · read from " + switch (found.source()) {
                    case OPENSSH_LINE -> "an OpenSSH line";
                    case RFC4716 -> "an SSH2 (RFC 4716) key";
                    case PEM_PUBLIC_KEY -> "a PEM public key";
                    case X509_CERTIFICATE -> "an X.509 certificate";
                    case OPENSSH_PRIVATE_KEY -> "an OpenSSH private key";
                    case PUTTY_KEY -> "a PuTTY private key";
                });
                SessionHistory.global().record(CONVERTER, "Convert " + k.displayType(), k.toLine(), k.toLine(), null);
            } catch (SshFormatException | IllegalArgumentException ex) {
                status.setText(ex.getMessage());
            }
        }

        void changePassphrase() {
            String text = input.getText();
            if (!SshKeys.looksLikePrivateKey(text)) {
                status.setText("Paste an OpenSSH private key (-----BEGIN OPENSSH PRIVATE KEY-----) or a PuTTY .ppk first.");
                return;
            }
            SshKeys.PrivateFormat format = (SshKeys.PrivateFormat) formatBox.getSelectedItem();
            char[] old = oldPass.getPassword();
            char[] p1 = newPass.getPassword();
            char[] p2 = repeatPass.getPassword();
            if (!Arrays.equals(p1, p2)) {
                status.setText("The new passphrases don't match.");
                Arrays.fill(old, '\0');
                Arrays.fill(p1, '\0');
                Arrays.fill(p2, '\0');
                return;
            }
            Arrays.fill(p2, '\0');
            String comment = commentField.getText().strip();
            repassButton.setEnabled(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
            status.setText("Working…");
            new SwingWorker<String, Void>() {
                @Override
                protected String doInBackground() throws Exception {
                    try {
                        SshKeys.PrivateKeyFile d = SshKeys.readPrivateKey(text, old);
                        return SshKeys.writePrivateKey(d.keys(), comment.isEmpty() ? d.comment() : comment, p1, format);
                    } finally {
                        Arrays.fill(old, '\0');
                        Arrays.fill(p1, '\0');
                    }
                }

                @Override
                protected void done() {
                    repassButton.setEnabled(true);
                    setCursor(null);
                    try {
                        String pem = get();
                        privateArea.setText(pem);
                        privateArea.setCaretPosition(0);
                        outputs.setSelectedIndex(4);
                        savedFormat = format;
                        savePrivateButton.setEnabled(true);
                        boolean encrypted = !pem.contains("Encryption: none") && (PuttyKey.looksLikePpk(pem)
                                || !OpenSshPrivateKey.cipherName(pem).equals("none"));
                        status.setText("Wrote " + format + (encrypted ? ", protected by the new passphrase."
                                : ", with no passphrase: anyone who gets this file can use the key."));
                        oldPass.setText("");
                        newPass.setText("");
                        repeatPass.setText("");
                    } catch (ExecutionException ex) {
                        status.setText(ex.getCause() instanceof OpenSshPrivateKey.PassphraseRequiredException
                                ? "This key has a passphrase: enter it as Current." : ex.getCause().getMessage());
                        savePrivateButton.setEnabled(false);
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                }
            }.execute();
        }
    }

    // ------------------------------------------------------------------ helpers

    static java.util.Optional<String> openFile(Component parent, JTextArea target) {
        File sshDir = new File(System.getProperty("user.home"), ".ssh");
        JFileChooser chooser = new JFileChooser(sshDir.isDirectory() ? sshDir : null);
        chooser.setFileHidingEnabled(false);
        if (chooser.showOpenDialog(parent) != JFileChooser.APPROVE_OPTION) {
            return java.util.Optional.empty();
        }
        Path p = chooser.getSelectedFile().toPath();
        try {
            if (Files.size(p) > MAX_FILE) {
                JOptionPane.showMessageDialog(parent, p.getFileName() + " is too large for a key file.", "SSH",
                        JOptionPane.WARNING_MESSAGE);
                return java.util.Optional.empty();
            }
            String text = Files.readString(p, StandardCharsets.UTF_8);
            target.setText(text);
            target.setCaretPosition(0);
            return java.util.Optional.of(text);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(parent, "Couldn't read " + p.getFileName() + ": " + ex.getMessage(), "SSH",
                    JOptionPane.ERROR_MESSAGE);
            return java.util.Optional.empty();
        }
    }

    private static String defaultComment() {
        String user = System.getProperty("user.name", "user");
        try {
            return user + "@" + InetAddress.getLocalHost().getHostName();
        } catch (IOException | SecurityException e) {
            return user;
        }
    }

    static void copyShown(JTabbedPane tabs) {
        JTextArea shown = (JTextArea) ((JScrollPane) tabs.getSelectedComponent()).getViewport().getView();
        shown.selectAll();
        shown.copy();
        shown.select(0, 0);
    }

    static void onChange(javax.swing.text.JTextComponent field, Runnable r) {
        field.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                r.run();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                r.run();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                r.run();
            }
        });
    }

    static JTextArea mono(int rows) {
        JTextArea a = new JTextArea(rows, 60);
        Ui.mono(a);
        a.setLineWrap(true);
        return a;
    }

    /** A result area: read-only, so it doesn't invite typing into it. */
    static JTextArea output(int rows) {
        JTextArea a = mono(rows);
        a.setEditable(false);
        return a;
    }

    static JPanel titled(String title, JComponent c) {
        JPanel p = new JPanel(Ui.border(0, 6));
        p.setBorder(new TitledBorder(title));
        p.add(new JScrollPane(c), BorderLayout.CENTER);
        return p;
    }

    static JTextArea note(String text) {
        return Ui.note(text);
    }

    static final class Form extends JPanel {
        private int row;

        Form(String title) {
            super(new GridBagLayout());
            setBorder(new TitledBorder(title));
            GridBagConstraints c = new GridBagConstraints();
            c.gridx = 2;
            c.gridy = 0;
            c.weightx = 1; // takes the spare width, so the labels stay at the left edge
            add(Box.createGlue(), c);
        }

        void row(String label, JComponent field) {
            GridBagConstraints c = new GridBagConstraints();
            c.insets = Ui.insets(3, 5, 3, 5);
            c.gridx = 0;
            c.gridy = row++;
            c.anchor = GridBagConstraints.WEST;
            add(new JLabel(label), c);
            c.gridx = 1;
            if (field instanceof JTextField) {
                c.fill = GridBagConstraints.HORIZONTAL; // all as wide as the widest, so their edges line up
            }
            add(field, c);
        }

        /** A row without a label, across both columns. */
        void wide(JComponent field) {
            GridBagConstraints c = new GridBagConstraints();
            c.insets = Ui.insets(3, 5, 3, 5);
            c.gridx = 0;
            c.gridy = row++;
            c.gridwidth = 2;
            c.anchor = GridBagConstraints.WEST;
            add(field, c);
        }
    }
}
