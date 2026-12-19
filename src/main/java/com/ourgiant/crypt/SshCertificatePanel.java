package com.ourgiant.crypt;

import com.ourgiant.crypt.crypto.ssh.OpenSshPrivateKey;
import com.ourgiant.crypt.crypto.ssh.SshCertificates;
import com.ourgiant.crypt.crypto.ssh.SshFormatException;
import com.ourgiant.crypt.crypto.ssh.SshKeys;
import com.ourgiant.crypt.crypto.ssh.SshPublicKey;

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;

/**
 * Signs a user or host public key with a CA's OpenSSH private key, giving a certificate
 * ({@code id_…-cert.pub}), like {@code ssh-keygen -s}. Neither the CA key nor its passphrase
 * goes into history.
 */
final class SshCertificatePanel extends JPanel {

    private static final List<String> EXTENSIONS = List.of("permit-pty", "permit-port-forwarding", "permit-agent-forwarding",
            "permit-X11-forwarding", "permit-user-rc", "no-touch-required");
    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm z");

    final JTextArea caArea = SshPanels.mono(6);
    final JPasswordField caPass = new JPasswordField(16);
    final JTextArea subjectArea = SshPanels.mono(6);
    final JRadioButton userCert = new JRadioButton("User", true);
    final JRadioButton hostCert = new JRadioButton("Host");
    final JTextField keyIdField = new JTextField(22);
    final JTextField principalsField = new JTextField(22);
    final JTextField validityField = new JTextField("+52w", 18);
    final JLabel validityPreview = new JLabel(" ");
    final JTextField serialField = new JTextField("0", 10);
    final JTextField forceCommandField = new JTextField(24);
    final JTextField sourceAddressField = new JTextField(24);
    final Map<String, JCheckBox> extensionBoxes = new LinkedHashMap<>();
    final JTextArea certArea = SshPanels.mono(4);
    final JTextArea howToArea = SshPanels.mono(6);
    final JTextField commandField = new JTextField(60);
    final JTabbedPane outputs = new JTabbedPane();
    final JButton signButton = new JButton("Sign");
    final JButton saveButton = new JButton("Save Certificate…");
    final JButton inspectButton = new JButton("Open in Inspector");
    final JLabel status = new JLabel(" ");

    private String subjectFileHint = "id_ed25519.pub";

    SshCertificatePanel(Consumer<String> openInInspector) {
        super(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        caArea.setLineWrap(false);
        subjectArea.setLineWrap(false);
        caArea.putClientProperty("JTextField.placeholderText", "The CA's OpenSSH private key (make one in Key Generator)");
        subjectArea.putClientProperty("JTextField.placeholderText", "The user's or host's public key (.pub) to sign");
        principalsField.putClientProperty("JTextField.placeholderText", "Comma-separated user names (or host names); empty: any");
        keyIdField.putClientProperty("JTextField.placeholderText", "Shown in server logs, e.g. alice@laptop");
        validityField.setToolTipText("+52w · -5m:+1d · 20260101:20270101 · YYYYMMDDHHMM[SS][Z] · always:forever");
        forceCommandField.putClientProperty("JTextField.placeholderText", "Optional: the only command this certificate may run");
        sourceAddressField.putClientProperty("JTextField.placeholderText", "Optional: e.g. 10.0.0.0/8,192.168.1.10");
        commandField.setEditable(false);
        commandField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        howToArea.setEditable(false);
        howToArea.setWrapStyleWord(true);
        certArea.setEditable(false);
        ButtonGroup g = new ButtonGroup();
        g.add(userCert);
        g.add(hostCert);

        JButton openCa = new JButton("Open…");
        JButton openSubject = new JButton("Open…");
        JPanel caBox = SshPanels.titled("CA private key", caArea);
        JPanel caSouth = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        caSouth.add(new JLabel("Passphrase:"));
        caSouth.add(caPass);
        caSouth.add(openCa);
        caBox.add(caSouth, BorderLayout.SOUTH);
        JPanel subjectBox = SshPanels.titled("Public key to sign", subjectArea);
        JPanel subjectSouth = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        subjectSouth.add(openSubject);
        subjectBox.add(subjectSouth, BorderLayout.SOUTH);
        JPanel keys = new JPanel(new GridLayout(1, 2, 10, 0));
        keys.add(caBox);
        keys.add(subjectBox);

        JPanel typeRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        typeRow.add(userCert);
        typeRow.add(hostCert);
        JPanel validityRow = new JPanel(new BorderLayout(0, 2));
        validityRow.add(validityField, BorderLayout.NORTH);
        validityRow.add(validityPreview, BorderLayout.SOUTH);
        validityPreview.setForeground(UIManager.getColor("Label.disabledForeground"));
        SshPanels.Form f = new SshPanels.Form("Certificate");
        f.row("Type:", typeRow);
        f.row("Key ID:", keyIdField);
        f.row("Principals:", principalsField);
        f.row("Valid:", validityRow);
        f.row("Serial:", serialField);

        JPanel extRow = new JPanel(new GridLayout(0, 2, 6, 0));
        for (String e : EXTENSIONS) {
            JCheckBox box = new JCheckBox(e, SshCertificates.DEFAULT_USER_EXTENSIONS.contains(e));
            extensionBoxes.put(e, box);
            extRow.add(box);
        }
        SshPanels.Form u = new SshPanels.Form("User certificate restrictions");
        u.row("force-command:", forceCommandField);
        u.row("source-address:", sourceAddressField);
        u.row("Allow:", extRow);

        JPanel forms = new JPanel(new BorderLayout(10, 0));
        forms.add(f, BorderLayout.WEST);
        forms.add(u, BorderLayout.CENTER);

        outputs.addTab("Certificate", new JScrollPane(certArea));
        outputs.addTab("How to Use", new JScrollPane(howToArea));

        JPanel center = new JPanel(new BorderLayout(0, 6));
        center.add(forms, BorderLayout.NORTH);
        center.add(outputs, BorderLayout.CENTER);
        JPanel cmd = new JPanel(new BorderLayout(6, 0));
        cmd.add(new JLabel("Same as:"), BorderLayout.WEST);
        cmd.add(commandField, BorderLayout.CENTER);
        center.add(cmd, BorderLayout.SOUTH);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, keys, center);
        split.setResizeWeight(0.3);

        JButton copy = new JButton("Copy Shown");
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.add(signButton);
        buttons.add(copy);
        buttons.add(saveButton);
        buttons.add(inspectButton);
        saveButton.setEnabled(false);
        inspectButton.setEnabled(false);
        JPanel south = new JPanel(new BorderLayout(6, 6));
        south.add(status, BorderLayout.CENTER);
        south.add(buttons, BorderLayout.EAST);

        add(split, BorderLayout.CENTER);
        add(south, BorderLayout.SOUTH);

        Runnable refresh = this::refresh;
        for (JTextField t : List.of(keyIdField, principalsField, validityField, serialField, forceCommandField, sourceAddressField)) {
            SshPanels.onChange(t, refresh);
        }
        userCert.addActionListener(e -> refresh());
        hostCert.addActionListener(e -> refresh());
        extensionBoxes.values().forEach(b -> b.addActionListener(e -> refresh()));
        openCa.addActionListener(e -> SshPanels.openFile(this, caArea));
        openSubject.addActionListener(e -> SshPanels.openFile(this, subjectArea));
        SshPanels.onChange(subjectArea, refresh);
        signButton.addActionListener(e -> sign());
        copy.addActionListener(e -> SshPanels.copyShown(outputs));
        saveButton.addActionListener(e -> save());
        inspectButton.addActionListener(e -> openInInspector.accept(certArea.getText()));
        refresh();
    }

    /** Updates the validity preview, user-only fields and the equivalent command as the form changes. */
    private void refresh() {
        boolean user = userCert.isSelected();
        forceCommandField.setEnabled(user);
        sourceAddressField.setEnabled(user);
        extensionBoxes.values().forEach(b -> b.setEnabled(user));
        try {
            SshCertificates.Validity v = SshCertificates.parseValidity(validityField.getText(), Instant.now(), ZoneId.systemDefault());
            validityPreview.setText(describe(v.from(), true) + " → " + describe(v.to(), false));
        } catch (IllegalArgumentException ex) {
            validityPreview.setText(ex.getMessage());
        }
        try {
            SshPublicKey subject = SshKeys.readPublicKey(subjectArea.getText()).key();
            subjectFileHint = switch (subject.baseType()) {
                case SshPublicKey.RSA -> "id_rsa.pub";
                case SshPublicKey.ED25519 -> "id_ed25519.pub";
                default -> subject.baseType().startsWith("ecdsa") ? "id_ecdsa.pub" : "key.pub";
            };
        } catch (SshFormatException ex) {
            // keep the last hint
        }
        String pub = hostCert.isSelected() ? "/etc/ssh/ssh_host_ed25519_key.pub" : subjectFileHint;
        commandField.setText(SshCertificates.sshKeygenCommand(request(null, 0, 1), validityField.getText(), "ca", pub));
        commandField.setCaretPosition(0);
    }

    private static String describe(long t, boolean start) {
        if (start && t == 0) {
            return "always";
        }
        if (!start && t == SshCertificates.FOREVER) {
            return "forever";
        }
        return WHEN.format(Instant.ofEpochSecond(t).atZone(ZoneId.systemDefault()));
    }

    private SshCertificates.Request request(SshPublicKey subject, long from, long to) {
        Map<String, String> critical = new LinkedHashMap<>();
        if (!forceCommandField.getText().isBlank()) {
            critical.put("force-command", forceCommandField.getText().strip());
        }
        if (!sourceAddressField.getText().isBlank()) {
            critical.put("source-address", sourceAddressField.getText().replace(" ", ""));
        }
        List<String> ext = new ArrayList<>();
        extensionBoxes.forEach((name, box) -> {
            if (box.isSelected()) {
                ext.add(name);
            }
        });
        List<String> principals = Arrays.stream(principalsField.getText().split(",")).map(String::strip).filter(p -> !p.isEmpty()).toList();
        long serial;
        try {
            serial = serialField.getText().isBlank() ? 0 : Long.parseUnsignedLong(serialField.getText().strip());
        } catch (NumberFormatException e) {
            serial = 0;
        }
        return new SshCertificates.Request(subject, hostCert.isSelected(), keyIdField.getText().strip(), principals, from, to, serial,
                critical, ext);
    }

    void sign() {
        String caText = caArea.getText();
        String subjectText = subjectArea.getText();
        if (!serialField.getText().isBlank() && !serialField.getText().strip().matches("\\d{1,20}")) {
            status.setText("The serial must be a whole number.");
            return;
        }
        SshCertificates.Validity v;
        SshPublicKey subject;
        try {
            v = SshCertificates.parseValidity(validityField.getText(), Instant.now(), ZoneId.systemDefault());
            subject = SshKeys.readPublicKey(subjectText).key();
        } catch (IllegalArgumentException | SshFormatException ex) {
            status.setText(ex.getMessage());
            return;
        }
        if (!OpenSshPrivateKey.looksLikeKey(caText)) {
            status.setText("Paste the CA's OpenSSH private key (-----BEGIN OPENSSH PRIVATE KEY-----).");
            return;
        }
        SshCertificates.Request req = request(subject, v.from(), v.to());
        char[] pass = caPass.getPassword();
        signButton.setEnabled(false);
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        status.setText("Signing…");
        new SwingWorker<SshPublicKey[], Void>() {
            @Override
            protected SshPublicKey[] doInBackground() throws Exception {
                try {
                    OpenSshPrivateKey.Decoded ca = OpenSshPrivateKey.decode(caText, pass);
                    if (ca.keys() == null) {
                        throw new SshFormatException("Security-key (FIDO) CA keys can't sign here");
                    }
                    return new SshPublicKey[]{SshCertificates.sign(req, ca.keys(), subject.comment()), ca.publicKey()};
                } finally {
                    Arrays.fill(pass, '\0');
                }
            }

            @Override
            protected void done() {
                signButton.setEnabled(true);
                setCursor(null);
                try {
                    SshPublicKey[] r = get();
                    SshPublicKey cert = r[0];
                    certArea.setText(cert.toLine());
                    certArea.setCaretPosition(0);
                    howToArea.setText(howTo(req.host(), r[1], req.principals()));
                    howToArea.setCaretPosition(0);
                    outputs.setSelectedIndex(0);
                    saveButton.setEnabled(true);
                    inspectButton.setEnabled(true);
                    caPass.setText("");
                    status.setText("Signed " + (req.host() ? "host" : "user") + " certificate \"" + req.keyId() + "\" with CA "
                            + r[1].sha256Fingerprint());
                    SessionHistory.global().record(SshPanels.SIGNER, "Sign " + (req.host() ? "host" : "user") + " certificate",
                            subject.toLine(), cert.toLine(), null);
                } catch (ExecutionException ex) {
                    status.setText(ex.getCause() instanceof OpenSshPrivateKey.PassphraseRequiredException
                            ? "The CA key has a passphrase: enter it next to the key." : ex.getCause().getMessage());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    /** Where the certificate and CA key go, for this kind of certificate. Package-private for tests. */
    static String howTo(boolean host, SshPublicKey ca, List<String> principals) {
        String caLine = new SshPublicKey(ca.type(), ca.blob(), "").toLine();
        if (host) {
            String pattern = principals.isEmpty() ? "*.example.com" : String.join(",", principals);
            return """
                    On the server:
                      1. Save the certificate next to the host key, e.g. /etc/ssh/ssh_host_ed25519_key-cert.pub
                      2. Add to /etc/ssh/sshd_config, then reload sshd:
                           HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub

                    On each client, add this line to ~/.ssh/known_hosts (or /etc/ssh/ssh_known_hosts):
                      @cert-authority %s %s

                    Clients then trust every host this CA signs for those names, with no first-connect prompt.
                    """.formatted(pattern, caLine);
        }
        return """
                For the user:
                  Save the certificate next to their private key with -cert.pub added,
                  e.g. ~/.ssh/id_ed25519-cert.pub. ssh picks it up automatically.

                On each server, once:
                  1. Save the CA public key as /etc/ssh/user_ca.pub:
                       %s
                  2. Add to /etc/ssh/sshd_config, then reload sshd:
                       TrustedUserCAKeys /etc/ssh/user_ca.pub

                The server then accepts this user for the listed principals (login names)%s
                until the certificate expires, with no authorized_keys entry.
                """.formatted(caLine, principals.isEmpty() ? " (none listed: any name, so list some)" : ": " + String.join(", ", principals));
    }

    private void save() {
        File sshDir = new File(System.getProperty("user.home"), ".ssh");
        JFileChooser chooser = new JFileChooser(sshDir.isDirectory() ? sshDir : null);
        String hint = hostCert.isSelected() ? "ssh_host_ed25519_key-cert.pub" : subjectFileHint.replace(".pub", "-cert.pub");
        chooser.setSelectedFile(new File(chooser.getCurrentDirectory(), hint));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path p = chooser.getSelectedFile().toPath();
        if (Files.exists(p) && JOptionPane.showConfirmDialog(this, p.getFileName() + " exists. Replace it?", SshPanels.SIGNER,
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            Files.writeString(p, certArea.getText().strip() + "\n", StandardCharsets.UTF_8);
            status.setText("Saved " + p);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Couldn't save: " + ex.getMessage(), SshPanels.SIGNER, JOptionPane.ERROR_MESSAGE);
        }
    }
}
