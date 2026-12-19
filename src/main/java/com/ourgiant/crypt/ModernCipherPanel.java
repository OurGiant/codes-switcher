package com.ourgiant.crypt;

import com.ourgiant.crypt.crypto.PasswordCipher;
import com.ourgiant.crypt.crypto.PasswordCipher.Algorithm;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.util.Arrays;
import java.util.concurrent.ExecutionException;

/**
 * Encoder/Decoder tab for password-based AES-256-GCM / ChaCha20-Poly1305.
 * Key derivation is deliberately slow, so work runs off the event thread.
 */
public class ModernCipherPanel extends JPanel {

    private final PasswordCipher cipher = new PasswordCipher();

    private final JComboBox<Algorithm> algorithmBox = new JComboBox<>(Algorithm.values());
    private final JPasswordField passwordField = new JPasswordField(24);
    private final JCheckBox showPassword = new JCheckBox("Show");
    private final JTextArea inputArea = textArea(true);
    private final JTextArea outputArea = textArea(false);
    private final JButton encryptButton = new JButton("Encrypt");
    private final JButton decryptButton = new JButton("Decrypt");
    private final JButton copyButton = new JButton("Copy Output");
    private final JButton clearButton = new JButton("Clear All");
    private final JTextArea status = Ui.status();

    public ModernCipherPanel() {
        super(Ui.border(10, 10));

        algorithmBox.setToolTipText("Used when encrypting. Decryption reads the algorithm from the data.");
        passwordField.setToolTipText("The key is derived from this password with PBKDF2-HMAC-SHA256 ("
                + PasswordCipher.DEFAULT_ITERATIONS + " iterations).");
        char echo = passwordField.getEchoChar();
        showPassword.addActionListener(e -> passwordField.setEchoChar(showPassword.isSelected() ? 0 : echo));

        JPanel controls = new JPanel(Ui.row(FlowLayout.LEFT));
        controls.add(new JLabel("Algorithm:"));
        controls.add(algorithmBox);
        controls.add(new JLabel("Password:"));
        controls.add(passwordField);
        controls.add(showPassword);
        controls.setBorder(Ui.pad(10, 10, 5, 10));

        JPanel center = new JPanel(Ui.grid(2, 1, 10, 10));
        center.setBorder(Ui.pad(5, 10, 5, 10));
        center.add(titled("Input (plaintext to encrypt, or Base64 to decrypt)", inputArea));
        center.add(titled("Output", outputArea));


        JPanel south = new JPanel(Ui.border(10, 0));
        south.setBorder(Ui.pad(0, 10, 10, 10));
        south.add(status, BorderLayout.CENTER);
        south.add(Ui.actions(encryptButton, clearButton, copyButton, decryptButton), BorderLayout.EAST);

        add(controls, BorderLayout.NORTH);
        add(center, BorderLayout.CENTER);
        add(south, BorderLayout.SOUTH);

        encryptButton.addActionListener(e -> run(true));
        decryptButton.addActionListener(e -> run(false));
        copyButton.addActionListener(e -> copyOutput());
        clearButton.addActionListener(e -> {
            inputArea.setText("");
            outputArea.setText("");
            status.setText(" ");
            inputArea.requestFocusInWindow();
        });
    }

    private void run(boolean encrypt) {
        String input = inputArea.getText();
        if (input.isEmpty()) {
            message("Please enter text to " + (encrypt ? "encrypt." : "decrypt."), "Input Required");
            return;
        }
        char[] password = passwordField.getPassword();
        if (password.length == 0) {
            message("Please enter a password.", "Password Required");
            return;
        }
        Algorithm algorithm = (Algorithm) algorithmBox.getSelectedItem();

        setBusy(true, encrypt ? "Encrypting…" : "Decrypting…");
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws Exception {
                try {
                    return encrypt
                            ? cipher.encrypt(input, password, algorithm)
                            : cipher.decrypt(input, password);
                } finally {
                    Arrays.fill(password, '\0');
                }
            }

            @Override
            protected void done() {
                setBusy(false, " ");
                try {
                    String result = get();
                    outputArea.setText(result);
                    outputArea.setCaretPosition(0);
                    if (!encrypt) {
                        MagicWord.right();
                        TextReveal.play(outputArea);
                    }
                    // The password is never recorded; restoring brings back the text and algorithm.
                    SessionHistory.global().record("AES / ChaCha20",
                            (encrypt ? "Encrypt · " + algorithm.displayName() : "Decrypt"), input, result, () -> {
                                algorithmBox.setSelectedItem(algorithm);
                                inputArea.setText(input);
                                outputArea.setText("");
                            });
                    if (!encrypt) {
                        status.setText("Decrypted with " + PasswordCipher.algorithmOf(input).displayName()
                                + " — integrity verified.");
                    } else {
                        status.setText("Encrypted with " + algorithm.displayName() + ".");
                    }
                } catch (ExecutionException ex) {
                    Throwable cause = ex.getCause();
                    outputArea.setText("");
                    message((encrypt ? "Encryption" : "Decryption") + " failed: " + cause.getMessage(), "Error");
                    if (cause instanceof PasswordCipher.AuthenticationException) {
                        MagicWord.wrong(ModernCipherPanel.this); // after the error is dismissed
                    }
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    private void setBusy(boolean busy, String text) {
        encryptButton.setEnabled(!busy);
        decryptButton.setEnabled(!busy);
        status.setText(text);
        setCursor(busy ? Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR) : null);
    }

    private void copyOutput() {
        if (outputArea.getText().isEmpty()) {
            message("No output to copy.", "Nothing to Copy");
            return;
        }
        outputArea.selectAll();
        outputArea.copy();
        outputArea.setCaretPosition(0);
        status.setText("Output copied to clipboard.");
    }

    private void message(String text, String title) {
        JOptionPane.showMessageDialog(this, text, title, JOptionPane.INFORMATION_MESSAGE);
    }

    private static JTextArea textArea(boolean editable) {
        JTextArea area = new JTextArea(10, 40);
        area.setLineWrap(true);
        area.setWrapStyleWord(!editable);
        Ui.mono(area);
        area.setEditable(editable);
        return area;
    }

    private static JPanel titled(String title, JTextArea area) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(new TitledBorder(title));
        p.add(new JScrollPane(area), BorderLayout.CENTER);
        return p;
    }

}
