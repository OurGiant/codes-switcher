package com.ourgiant.crypt;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.prefs.Preferences;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

class UiTest {

    private static final Path SOURCES = Path.of("src/main/java/com/ourgiant/crypt");

    static Stream<String> themes() {
        return Stream.of(ThemeManager.getAvailableThemeNames());
    }

    @AfterEach
    void resetScale() {
        System.clearProperty("flatlaf.uiScale");
        ThemeManager.applyTheme("Flat Light");
    }

    /** Fixed fonts and pixel sizes ignore display scaling: text came out at half size on 2x displays. */
    @Test
    void sourcesUseNoFixedFontsOrSizes() throws IOException {
        Pattern fixed = Pattern.compile("new Font\\(|deriveFont\\([^)]*\\d+f\\)|new FlowLayout\\(|new (java\\.awt\\.)?Insets\\(\\d"
                + "|new EmptyBorder\\(|createEmptyBorder\\(\\d|create(Horizontal|Vertical)Strut\\(\\d|setSize\\(\\d"
                + "|set(Preferred|Minimum|Maximum)Size\\(new Dimension\\(\\d|set(Preferred|Max|Min)Width\\(\\d"
                + "|new BorderLayout\\(\\d|new GridLayout\\(\\d+, \\d+, \\d");
        List<String> hits = new ArrayList<>();
        try (Stream<Path> files = Files.list(SOURCES)) {
            for (Path f : files.filter(p -> p.toString().endsWith(".java") && !p.endsWith("Ui.java")).toList()) {
                List<String> lines = Files.readAllLines(f);
                for (int i = 0; i < lines.size(); i++) {
                    // The digital-rain progress bar needs the system font for its katakana, and scales it itself;
                    // Macrodata's grid scales its graphics.
                    boolean drawn = f.endsWith("MatrixProgressBarUI.java") && lines.get(i).contains("cell + 1")
                            || f.endsWith("MacrodataDialog.java") && lines.get(i).contains("g2.setFont(MONO");
                    if (!drawn && fixed.matcher(lines.get(i)).find()) {
                        hits.add(f.getFileName() + ":" + (i + 1) + " " + lines.get(i).strip());
                    }
                }
            }
        }
        assertEquals(List.of(), hits, "Use the Ui helpers so sizes follow display scaling");
    }

    @ParameterizedTest
    @MethodSource("themes")
    void textIsReadableAndTheSelectionVisibleInEveryTheme(String theme) {
        assertTrue(ThemeManager.applyTheme(theme));
        checkColors();
    }

    @Test
    void hiddenThemesAreReadableToo() {
        assertTrue(ThemeManager.applyCourierTheme());
        checkColors();
        assertTrue(ThemeManager.applyPlanetTheme());
        checkColors();
    }

    private static void checkColors() {
        Color panel = UIManager.getColor("Panel.background");
        Color list = UIManager.getColor("List.background");
        for (Color c : new Color[]{Ui.secondary(), Ui.good(), Ui.warn(), Ui.bad()}) {
            assertTrue(Ui.contrast(c, panel) >= Ui.MIN_CONTRAST, c + " on " + panel);
        }
        assertTrue(Ui.contrast(UIManager.getColor("TextField.placeholderForeground"),
                UIManager.getColor("TextField.background")) >= Ui.MIN_CONTRAST, "hints in text boxes");
        assertTrue(Ui.contrast(Ui.navHeading(), list) >= Ui.MIN_CONTRAST, "group headings on " + list);
        assertTrue(Ui.contrast(Ui.navSelectionForeground(), Ui.navSelectionBackground()) >= Ui.MIN_CONTRAST);
        assertTrue(Ui.contrast(Ui.navSelectionBackground(), list) >= Ui.MIN_SELECTION_CONTRAST, "selection must stand out from " + list);

        JButton main = Ui.primary(new JButton("Go"));
        Color fill = paintedFill(main);
        assertTrue(Ui.contrast(fill, panel) >= 1.5, "main button " + fill + " must stand out from " + panel);
        assertTrue(Ui.contrast(main.getForeground(), fill) >= Ui.MIN_CONTRAST, main.getForeground() + " on " + fill);
    }

    /** The colour actually drawn, since themes can paint buttons with gradients of their own. */
    private static Color paintedFill(JButton b) {
        b.setSize(b.getPreferredSize());
        BufferedImage im = new BufferedImage(b.getWidth(), b.getHeight(), BufferedImage.TYPE_INT_RGB);
        Graphics2D g = im.createGraphics();
        b.paint(g);
        g.dispose();
        return new Color(im.getRGB(b.getWidth() / 2, Ui.px(5)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"1", "2"})
    void interfaceAndCodeTextAreTheSameSizeAtAnyScale(String scale) {
        System.setProperty("flatlaf.uiScale", scale);
        ThemeManager.applyTheme("Flat Light");
        Font ui = new JLabel("x").getFont();
        Font code = Ui.mono(new JTextArea()).getFont();
        assertEquals("Inter", ui.getFamily());
        assertEquals("JetBrains Mono", code.getFamily());
        assertEquals(ui.getSize(), code.getSize());
        assertEquals(10 * Integer.parseInt(scale), Ui.px(10));
    }

    /** Symbols the bundled fonts lack must still come from another font, not show as empty boxes. */
    @Test
    void everySymbolInTheInterfaceCanBeDrawn() throws IOException {
        ThemeManager.applyTheme("Flat Light");
        Font ui = new JLabel().getFont();
        Font code = Ui.mono(new JTextArea()).getFont();
        StringBuilder missing = new StringBuilder();
        try (Stream<Path> files = Files.list(SOURCES)) {
            for (Path f : files.filter(p -> p.toString().endsWith("Panel.java") || p.toString().endsWith("Panels.java")
                    || p.toString().endsWith("App.java") || p.endsWith("MainWindow.java")).toList()) {
                Files.readString(f).lines().filter(l -> !l.strip().startsWith("*") && !l.strip().startsWith("/"))
                        .flatMapToInt(String::codePoints).filter(c -> c > 126)
                        .filter(c -> !ui.canDisplay(c) || !code.canDisplay(c))
                        .forEach(c -> missing.append(f.getFileName()).append(" U+").append(Integer.toHexString(c)).append('\n'));
            }
        }
        assertEquals("", missing.toString());
    }

    @Test
    void windowSizeIsCappedToTheScreen() {
        assertEquals(new Dimension(800, 600), MainWindow.fit(new Dimension(1280, 840), new Rectangle(0, 0, 800, 600)));
        assertEquals(Ui.size(1280, 840), MainWindow.fit(new Dimension(1280, 840), new Rectangle(0, 0, 9000, 9000)));
    }

    /** Needs a display: CI runs the tests under xvfb. */
    @ParameterizedTest
    @ValueSource(strings = {"1", "2"})
    void everyScreenFitsAtItsStartingAndSmallestSize(String scale) throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "no display");
        System.setProperty("flatlaf.uiScale", scale);
        Preferences node = Preferences.userRoot().node("codes-switcher-ui-test-" + ProcessHandle.current().pid());
        MainWindow[] w = new MainWindow[1];
        List<String> problems = new ArrayList<>();
        try {
            SwingUtilities.invokeAndWait(() -> {
                ThemeManager.applyTheme("Flat Light");
                w[0] = new MainWindow(null, new AppPreferences(node));
                w[0].addNotify();
            });
            for (Dimension size : new Dimension[]{Ui.size(1280, 840), Ui.size(1130, 720)}) {
                for (ScreenCatalog.Entry e : ScreenCatalog.ENTRIES) {
                    SwingUtilities.invokeAndWait(() -> {
                        w[0].setMinimumSize(null);
                        w[0].setSize(size);
                        w[0].showScreen(e.title());
                        longStatus(w[0].getContentPane());
                        w[0].validate();
                    });
                    for (int i = 0; i < 3; i++) { // wrapped rows and notes ask for their height a moment later
                        SwingUtilities.invokeAndWait(w[0]::validate);
                    }
                    SwingUtilities.invokeAndWait(() -> LayoutProblems.in(w[0].getContentPane())
                            .forEach(p -> problems.add(size.width + "x" + size.height + " " + e.title() + ": " + p)));
                }
            }
        } finally {
            SwingUtilities.invokeAndWait(() -> {
                if (w[0] != null) {
                    w[0].dispose();
                }
            });
            node.removeNode();
        }
        assertEquals("", String.join("\n", problems));
    }

    private static void longStatus(Container parent) {
        for (Component c : parent.getComponents()) {
            if (c instanceof JTextArea t && "status".equals(t.getName())) {
                t.setText("Couldn't read the key: it is protected by a passphrase, so type the passphrase in the "
                        + "Current field and press Convert Private Key again.");
            } else if (c instanceof Container k) {
                longStatus(k);
            }
        }
    }
}
