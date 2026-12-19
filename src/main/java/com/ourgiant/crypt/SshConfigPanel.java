package com.ourgiant.crypt;

import com.ourgiant.crypt.crypto.ssh.SshConfig;

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.List;

/**
 * Builds Host blocks for {@code ~/.ssh/config}, checks a config for mistakes and shows which
 * settings ssh would use for a host. Logic is in {@link SshConfig}.
 */
final class SshConfigPanel extends JPanel {

    final JTextField aliasField = new JTextField(18);
    final JTextField hostNameField = new JTextField(22);
    final JTextField userField = new JTextField(14);
    final JSpinner portSpinner = new JSpinner(new SpinnerNumberModel(22, 1, 65535, 1));
    final JTextField identityField = new JTextField(22);
    final JCheckBox identitiesOnlyBox = new JCheckBox("Only this key (IdentitiesOnly)", true);
    final JTextField proxyJumpField = new JTextField(18);
    final JCheckBox forwardAgentBox = new JCheckBox("Forward agent");
    final JTextField forwardsField = new JTextField(22);
    final JSpinner aliveSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 3600, 15));
    final JCheckBox addKeysBox = new JCheckBox("Add key to agent on first use");
    final JTextArea previewArea = SshPanels.mono(8);
    final JTextField commandField = new JTextField(40);
    final JTextArea configArea = SshPanels.mono(14);
    final JTextArea reportArea = SshPanels.mono(10);
    final JComboBox<String> hostBox = new JComboBox<>();
    final JLabel status = new JLabel(" ");

    SshConfigPanel() {
        super(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        aliasField.putClientProperty("JTextField.placeholderText", "Name you'll type: ssh db");
        hostNameField.putClientProperty("JTextField.placeholderText", "Real host name or IP");
        identityField.putClientProperty("JTextField.placeholderText", "~/.ssh/id_ed25519");
        proxyJumpField.putClientProperty("JTextField.placeholderText", "Optional: jump host, e.g. bastion");
        forwardsField.putClientProperty("JTextField.placeholderText", "e.g. 5432 localhost:5432; 8080 web:80");
        forwardAgentBox.setToolTipText("Lets this server use your local keys while you're connected; only for servers you trust");
        aliveSpinner.setToolTipText("Seconds between keep-alive messages (0: off). 30–60 stops idle connections being dropped.");
        portSpinner.setEditor(new JSpinner.NumberEditor(portSpinner, "#"));
        previewArea.setEditable(false);
        previewArea.setLineWrap(false);
        configArea.setLineWrap(false);
        reportArea.setEditable(false);
        commandField.setEditable(false);
        commandField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        hostBox.setEditable(true);
        configArea.putClientProperty("JTextField.placeholderText", "Open your ~/.ssh/config, paste one, or add hosts from the left");

        JButton browseKey = new JButton("…");
        browseKey.setToolTipText("Choose a private key file");
        JPanel keyRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        keyRow.add(identityField);
        keyRow.add(browseKey);
        SshPanels.Form f = new SshPanels.Form("New host");
        f.row("Alias:", aliasField);
        f.row("HostName:", hostNameField);
        f.row("User:", userField);
        f.row("Port:", portSpinner);
        f.row("Key:", keyRow);
        f.row("", identitiesOnlyBox);
        f.row("ProxyJump:", proxyJumpField);
        f.row("Forwards:", forwardsField);
        f.row("Keep-alive:", aliveSpinner);
        f.row("", forwardAgentBox);
        f.row("", addKeysBox);

        JButton addButton = new JButton("Add to Config →");
        JButton copyBlock = new JButton("Copy");
        JPanel previewButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        previewButtons.add(copyBlock);
        previewButtons.add(addButton);
        JPanel preview = SshPanels.titled("Host block", previewArea);
        JPanel previewSouth = new JPanel(new BorderLayout(0, 4));
        JPanel cmd = new JPanel(new BorderLayout(6, 0));
        cmd.add(new JLabel("Same as:"), BorderLayout.WEST);
        cmd.add(commandField, BorderLayout.CENTER);
        previewSouth.add(cmd, BorderLayout.NORTH);
        previewSouth.add(previewButtons, BorderLayout.SOUTH);
        preview.add(previewSouth, BorderLayout.SOUTH);

        JPanel left = new JPanel(new BorderLayout(0, 6));
        left.add(f, BorderLayout.NORTH);
        left.add(preview, BorderLayout.CENTER);

        JButton open = new JButton("Open…");
        JButton save = new JButton("Save…");
        JButton check = new JButton("Check");
        JButton resolve = new JButton("Show Settings");
        JPanel configBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        configBar.add(open);
        configBar.add(save);
        configBar.add(check);
        JPanel configBox = SshPanels.titled("ssh config", configArea);
        configBox.add(configBar, BorderLayout.SOUTH);

        JPanel hostRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        hostRow.add(new JLabel("Settings for host:"));
        hostRow.add(hostBox);
        hostRow.add(resolve);
        JPanel reportBox = SshPanels.titled("Report", reportArea);
        reportBox.add(hostRow, BorderLayout.NORTH);

        JSplitPane right = new JSplitPane(JSplitPane.VERTICAL_SPLIT, configBox, reportBox);
        right.setResizeWeight(0.55);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        split.setResizeWeight(0.4);
        add(split, BorderLayout.CENTER);
        JPanel south = new JPanel(new BorderLayout());
        south.add(status, BorderLayout.CENTER);
        south.add(SshPanels.note("ssh uses the first value it finds for each setting, so specific hosts go above \"Host *\". "
                + "Match blocks and Include files aren't evaluated here."), BorderLayout.SOUTH);
        add(south, BorderLayout.SOUTH);

        for (JTextField t : List.of(aliasField, hostNameField, userField, identityField, proxyJumpField, forwardsField)) {
            SshPanels.onChange(t, this::updatePreview);
        }
        for (AbstractButton b : List.of(identitiesOnlyBox, forwardAgentBox, addKeysBox)) {
            b.addActionListener(e -> updatePreview());
        }
        portSpinner.addChangeListener(e -> updatePreview());
        aliveSpinner.addChangeListener(e -> updatePreview());
        browseKey.addActionListener(e -> chooseKey());
        copyBlock.addActionListener(e -> {
            previewArea.selectAll();
            previewArea.copy();
            previewArea.select(0, 0);
        });
        addButton.addActionListener(e -> addToConfig());
        open.addActionListener(e -> openConfig());
        save.addActionListener(e -> saveConfig());
        check.addActionListener(e -> check());
        resolve.addActionListener(e -> resolve());
        hostBox.addActionListener(e -> {
            if ("comboBoxEdited".equals(e.getActionCommand())) {
                resolve();
            }
        });
        updatePreview();
    }

    SshConfig.HostEntry entry() {
        List<String> forwards = Arrays.stream(forwardsField.getText().split(";")).map(String::strip).filter(s -> !s.isEmpty()).toList();
        return new SshConfig.HostEntry(aliasField.getText().strip(), hostNameField.getText().strip(), userField.getText().strip(),
                (Integer) portSpinner.getValue(), identityField.getText().strip(), identitiesOnlyBox.isSelected(),
                proxyJumpField.getText().strip(), forwardAgentBox.isSelected(), forwards, (Integer) aliveSpinner.getValue(),
                addKeysBox.isSelected());
    }

    private void updatePreview() {
        SshConfig.HostEntry e = entry();
        if (e.alias().isEmpty()) {
            previewArea.setText("");
            commandField.setText("");
            return;
        }
        try {
            previewArea.setText(e.toConfig());
            commandField.setText(e.toCommand());
            commandField.setCaretPosition(0);
        } catch (IllegalArgumentException ex) {
            previewArea.setText("# " + ex.getMessage());
        }
    }

    void addToConfig() {
        try {
            SshConfig.HostEntry e = entry();
            String block = e.toConfig();
            if (SshConfig.parse(configArea.getText()).hostAliases().stream().anyMatch(a -> a.equalsIgnoreCase(e.alias()))) {
                status.setText("The config already has a Host " + e.alias() + "; change the alias or edit that block.");
                return;
            }
            configArea.setText(SshConfig.insertHost(configArea.getText(), block));
            configArea.setCaretPosition(0);
            status.setText("Added Host " + e.alias() + ". Save the config to use it.");
            check();
        } catch (IllegalArgumentException ex) {
            status.setText(ex.getMessage());
        }
    }

    void check() {
        SshConfig c = SshConfig.parse(configArea.getText());
        StringBuilder sb = new StringBuilder();
        List<String> aliases = c.hostAliases();
        sb.append(c.blocks().size()).append(" block").append(c.blocks().size() == 1 ? "" : "s").append(", ")
                .append(c.settings().size()).append(" setting").append(c.settings().size() == 1 ? "" : "s");
        if (!aliases.isEmpty()) {
            sb.append("\nHosts: ").append(String.join(", ", aliases));
        }
        sb.append("\n\n");
        for (SshConfig.Issue i : c.check()) {
            sb.append(switch (i.severity()) {
                case ERROR -> "✗ ";
                case WARNING -> "⚠ ";
                case NOTE -> "· ";
            });
            if (i.line() > 0) {
                sb.append("Line ").append(i.line()).append(": ");
            }
            sb.append(i.message()).append('\n');
        }
        reportArea.setText(sb.toString());
        reportArea.setCaretPosition(0);
        Object selected = hostBox.getEditor().getItem();
        hostBox.removeAllItems();
        aliases.forEach(hostBox::addItem);
        hostBox.getEditor().setItem(selected);
    }

    void resolve() {
        Object item = hostBox.getEditor().getItem();
        String host = item == null ? "" : item.toString().strip();
        if (host.isEmpty()) {
            status.setText("Type or choose a host to see the settings ssh would use for it.");
            return;
        }
        StringBuilder sb = new StringBuilder("Settings ssh would use for \"").append(host).append("\":\n\n");
        List<SshConfig.Resolved> resolved = SshConfig.parse(configArea.getText()).resolve(host);
        if (resolved.isEmpty()) {
            sb.append("  (nothing in this config applies; ssh connects to ").append(host).append(" with its defaults)\n");
        }
        for (SshConfig.Resolved r : resolved) {
            for (int i = 0; i < r.values().size(); i++) {
                sb.append("  ").append(String.format("%-22s", r.keyword())).append(r.values().get(i))
                        .append("   (line ").append(r.lines().get(i)).append(")\n");
            }
        }
        if (resolved.stream().noneMatch(r -> r.keyword().equalsIgnoreCase("HostName"))) {
            sb.append("\n  No HostName: ssh connects to \"").append(host).append("\" itself.\n");
        }
        reportArea.setText(sb.toString());
        reportArea.setCaretPosition(0);
        status.setText(" ");
    }

    private void chooseKey() {
        File sshDir = new File(System.getProperty("user.home"), ".ssh");
        JFileChooser chooser = new JFileChooser(sshDir.isDirectory() ? sshDir : null);
        chooser.setFileHidingEnabled(false);
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            String path = chooser.getSelectedFile().getAbsolutePath();
            String home = System.getProperty("user.home");
            if (path.endsWith(".pub")) {
                path = path.substring(0, path.length() - 4);
            }
            identityField.setText(path.startsWith(home + File.separator) ? "~" + path.substring(home.length()).replace('\\', '/')
                    : path.replace('\\', '/'));
        }
    }

    private static File defaultConfig() {
        return new File(new File(System.getProperty("user.home"), ".ssh"), "config");
    }

    private void openConfig() {
        File def = defaultConfig();
        JFileChooser chooser = new JFileChooser(def.getParentFile().isDirectory() ? def.getParentFile() : null);
        chooser.setFileHidingEnabled(false);
        if (def.isFile()) {
            chooser.setSelectedFile(def);
        }
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path p = chooser.getSelectedFile().toPath();
        try {
            if (Files.size(p) > 1024 * 1024) {
                status.setText(p.getFileName() + " is too large for an ssh config.");
                return;
            }
            configArea.setText(Files.readString(p, StandardCharsets.UTF_8));
            configArea.setCaretPosition(0);
            status.setText("Opened " + p);
            check();
        } catch (IOException ex) {
            status.setText("Couldn't read " + p.getFileName() + ": " + ex.getMessage());
        }
    }

    private void saveConfig() {
        File def = defaultConfig();
        JFileChooser chooser = new JFileChooser(def.getParentFile().isDirectory() ? def.getParentFile() : null);
        chooser.setFileHidingEnabled(false);
        chooser.setSelectedFile(def);
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path p = chooser.getSelectedFile().toPath();
        try {
            String backup = save(p, configArea.getText());
            status.setText("Saved " + p + (backup != null ? " (previous version kept as " + backup + ")" : ""));
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Couldn't save: " + ex.getMessage(), SshPanels.CONFIG, JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Writes the config, first copying any existing file to {@code name.bak}, readable only by its
     * owner (ssh refuses a config others can write). Returns the backup's file name, or null.
     */
    static String save(Path p, String text) throws IOException {
        String backup = null;
        if (Files.exists(p)) {
            Path bak = p.resolveSibling(p.getFileName() + ".bak");
            Files.copy(p, bak, StandardCopyOption.REPLACE_EXISTING);
            backup = bak.getFileName().toString();
        }
        SshPanels.writeOwnerOnly(p, text.endsWith("\n") ? text : text + "\n");
        return backup;
    }
}
