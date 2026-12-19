package com.ourgiant.crypt;

import com.formdev.flatlaf.FlatLaf;
import com.formdev.flatlaf.fonts.inter.FlatInterFont;
import com.formdev.flatlaf.fonts.jetbrains_mono.FlatJetBrainsMonoFont;
import com.formdev.flatlaf.util.UIScale;

import javax.swing.*;
import javax.swing.border.Border;
import java.awt.*;

/**
 * The app's shared look: bundled fonts, sizes that follow display scaling, and colours derived from
 * the active theme. Screens use these instead of fixed fonts, pixel sizes and colours, which come out
 * at half size on a 2x display. Sizes are read when a component is built, so a theme must be applied first.
 */
final class Ui {

    /** Lowest text contrast allowed for secondary text and status colours (WCAG AA). */
    static final double MIN_CONTRAST = 4.5;

    /** How much the selected tool must stand out from the sidebar around it. */
    static final double MIN_SELECTION_CONTRAST = 1.3;

    private static final String SECONDARY = "CodesSwitcher.secondaryForeground";
    private static final String NAV_HEADING = "CodesSwitcher.navHeadingForeground";
    private static final String SELECTION_BG = "CodesSwitcher.navSelectionBackground";
    private static final String SELECTION_FG = "CodesSwitcher.navSelectionForeground";

    private Ui() {
    }

    // ------------------------------------------------------------------ theme

    /** Registers the bundled fonts and makes every FlatLaf theme use them. Call before applying a theme. */
    static void installFonts() {
        FlatInterFont.installLazy();
        FlatJetBrainsMonoFont.installLazy();
        FlatLaf.setPreferredFontFamily(FlatInterFont.FAMILY);
        FlatLaf.setPreferredMonospacedFontFamily(FlatJetBrainsMonoFont.FAMILY);
    }

    /** Adds the app's own defaults to the theme that was just applied; they go away with that theme. */
    static void installDefaults() {
        UIDefaults d = UIManager.getLookAndFeelDefaults();
        Color panel = UIManager.getColor("Panel.background");
        Color text = UIManager.getColor("Label.foreground");
        Color list = UIManager.getColor("List.background");

        // Sections are a bold heading over their content, not a box around it.
        Font base = UIManager.getFont("defaultFont");
        d.put("TitledBorder.font", new javax.swing.plaf.FontUIResource(base.deriveFont(Font.BOLD)));
        d.put("TitledBorder.border", new javax.swing.plaf.BorderUIResource(pad(4, 0, 4, 0)));
        d.put("TitledBorder.titleColor", text);

        d.put(SECONDARY, readable(UIManager.getColor("Label.disabledForeground"), panel, text));

        Color accent = UIManager.getColor("Component.accentColor");
        if (accent == null) {
            accent = UIManager.getColor("Component.focusColor");
        }
        Color onAccent = textOn(accent);
        Color hover = mix(accent, onAccent, 0.10);
        Color pressed = mix(accent, onAccent, 0.18);
        d.put("[style]Button.primary", "background: " + hex(accent) + "; foreground: " + hex(onAccent)
                + "; focusedBackground: " + hex(accent)
                + "; hoverBackground: " + hex(hover) + "; pressedBackground: " + hex(pressed)
                + "; borderColor: " + hex(accent) + "; hoverBorderColor: " + hex(hover));

        for (String field : new String[]{"TextField", "PasswordField", "FormattedTextField", "ComboBox", "TextArea"}) {
            Color hint = UIManager.getColor("TextField.placeholderForeground");
            d.put(field + ".placeholderForeground", new javax.swing.plaf.ColorUIResource(readable(
                    hint != null ? hint : UIManager.getColor("Label.disabledForeground"),
                    UIManager.getColor("TextField.background"), text)));
        }
        d.put(NAV_HEADING, readable(UIManager.getColor("Label.disabledForeground"), list, text));
        Color selection = mix(list, accent, 0.28);
        for (double t = 0.33; contrast(selection, list) < MIN_SELECTION_CONTRAST && t < 1; t += 0.05) {
            selection = mix(list, accent, t);
        }
        d.put(SELECTION_BG, selection);
        d.put(SELECTION_FG, readable(UIManager.getColor("List.foreground"), selection, textOn(selection)));
    }

    /** Quieter text colour (hints, notes, group headings) that still meets {@link #MIN_CONTRAST}. */
    static Color secondary() {
        Color c = UIManager.getColor(SECONDARY);
        return c != null ? c : UIManager.getColor("Label.disabledForeground");
    }

    /** Group headings in the sidebar, which has its own background in some themes. */
    static Color navHeading() {
        return UIManager.getColor(NAV_HEADING);
    }

    static Color navSelectionBackground() {
        return UIManager.getColor(SELECTION_BG);
    }

    static Color navSelectionForeground() {
        return UIManager.getColor(SELECTION_FG);
    }

    static Color good() {
        return status(new Color(46, 125, 50));
    }

    static Color warn() {
        return status(new Color(230, 126, 34));
    }

    static Color bad() {
        return status(new Color(198, 40, 40));
    }

    private static Color status(Color c) {
        Color panel = UIManager.getColor("Panel.background");
        return panel == null ? c : readable(c, panel, textOn(panel));
    }

    /** {@code c}, moved towards {@code towards} only as far as needed to be readable on {@code background}. */
    static Color readable(Color c, Color background, Color towards) {
        for (int i = 0; i <= 20; i++) {
            Color m = mix(c, towards, i / 20.0);
            if (contrast(m, background) >= MIN_CONTRAST) {
                return m;
            }
        }
        return towards;
    }

    private static Color textOn(Color background) {
        return contrast(Color.WHITE, background) >= MIN_CONTRAST
                || contrast(Color.WHITE, background) >= contrast(Color.BLACK, background) ? Color.WHITE : Color.BLACK;
    }

    private static Color mix(Color a, Color b, double t) {
        return new Color((int) Math.round(a.getRed() + (b.getRed() - a.getRed()) * t),
                (int) Math.round(a.getGreen() + (b.getGreen() - a.getGreen()) * t),
                (int) Math.round(a.getBlue() + (b.getBlue() - a.getBlue()) * t));
    }

    /** WCAG contrast ratio, 1 (none) to 21 (black on white). */
    static double contrast(Color a, Color b) {
        double x = luminance(a);
        double y = luminance(b);
        return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
    }

    private static double luminance(Color c) {
        return 0.2126 * linear(c.getRed()) + 0.7152 * linear(c.getGreen()) + 0.0722 * linear(c.getBlue());
    }

    private static double linear(int channel) {
        double v = channel / 255.0;
        return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    }

    private static String hex(Color c) {
        return String.format("#%02x%02x%02x", c.getRed(), c.getGreen(), c.getBlue());
    }

    // ------------------------------------------------------------------ sizes and spacing

    /** A size given for a 1x display, in this display's pixels. */
    static int px(int size) {
        return UIScale.scale(size);
    }

    static Dimension size(int width, int height) {
        return new Dimension(px(width), px(height));
    }

    static Insets insets(int top, int left, int bottom, int right) {
        return new Insets(px(top), px(left), px(bottom), px(right));
    }

    static Border pad(int top, int left, int bottom, int right) {
        return BorderFactory.createEmptyBorder(px(top), px(left), px(bottom), px(right));
    }

    static BorderLayout border(int hgap, int vgap) {
        return new BorderLayout(px(hgap), px(vgap));
    }

    static GridLayout grid(int rows, int cols, int hgap, int vgap) {
        return new GridLayout(rows, cols, px(hgap), px(vgap));
    }

    static Component hgap(int width) {
        return Box.createHorizontalStrut(px(width));
    }

    static Component vgap(int height) {
        return Box.createVerticalStrut(px(height));
    }

    /** A row of controls; {@code align} is a {@link FlowLayout} constant. */
    static RowLayout row(int align) {
        return row(align, 6, 4);
    }

    static RowLayout row(int align, int hgap, int vgap) {
        return new RowLayout(align, px(hgap), px(vgap));
    }

    // ------------------------------------------------------------------ components

    /** Code font, at the same size as the rest of the interface. */
    static <T extends JComponent> T mono(T c) {
        c.putClientProperty("FlatLaf.styleClass", "monospaced");
        return c;
    }

    /** Code font at a specific size, for the few places that draw large or decorative text. */
    static Font monoFont(int style, float size) {
        return unscaledMonoFont(style, UIScale.scale(size));
    }

    /** Like {@link #monoFont} for painting that already scales its graphics. */
    static Font unscaledMonoFont(int style, float size) {
        Font f = UIManager.getFont("monospaced.font");
        return (f != null ? f : new Font(Font.MONOSPACED, Font.PLAIN, 12)).deriveFont(style, size);
    }

    /** Marks a screen's one main button, filled with the theme's accent colour. */
    static JButton primary(JButton b) {
        b.putClientProperty("FlatLaf.styleClass", "primary");
        return b;
    }

    /** A screen's button row: right-aligned, with the main button last, in the corner. */
    static JPanel actions(JButton main, JButton... others) {
        JPanel p = new JPanel(row(FlowLayout.RIGHT, 8, 4));
        for (JButton b : others) {
            p.add(b);
        }
        p.add(primary(main));
        return p;
    }

    /** One line of secondary text. */
    static JLabel hint(String text) {
        return new JLabel(text) {
            @Override
            public void updateUI() {
                super.updateUI();
                setForeground(secondary()); // follow the theme
            }
        };
    }

    /** A paragraph of secondary text that wraps to the width it gets. */
    static JTextArea note(String text) {
        return new Note(text);
    }

    /** Where a screen reports what happened: beside its buttons, wrapping when the message is long. */
    static JTextArea status() {
        Note n = new Note(" ") {
            @Override
            public void updateUI() {
                super.updateUI();
                setBorder(pad(3, 0, 3, 0)); // level with the text on the buttons
                setForeground(UIManager.getColor("Label.foreground"));
            }
        };
        n.setName("status");
        return n;
    }

    private static class Note extends JTextArea {
        Note(String text) {
            super(text);
            setLineWrap(true);
            setWrapStyleWord(true);
            setEditable(false);
            setFocusable(false);
        }

        @Override
        public void updateUI() {
            super.updateUI();
            setOpaque(false);
            setBorder(null);
            setFont(UIManager.getFont("Label.font"));
            setForeground(secondary());
        }

        @Override
        public void setBounds(int x, int y, int width, int height) {
            boolean widthChanged = width != getWidth();
            super.setBounds(x, y, width, height);
            if (widthChanged && getPreferredSize().height != height) {
                SwingUtilities.invokeLater(this::revalidate); // the wrapped height is only known now
            }
        }

        @Override
        public Dimension getPreferredSize() {
            if (getWidth() == 0) {
                // Before it has a width, wrap at a comfortable line length instead of one word per line.
                super.setBounds(getX(), getY(), px(600), px(20));
            }
            return super.getPreferredSize();
        }

        @Override
        public Dimension getMinimumSize() {
            return new Dimension(px(100), getPreferredSize().height);
        }
    }

    /** Scales a table's preferred column widths, and keeps every column wide enough for its heading. */
    static void columnWidths(JTable table, int... widths) {
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(px(widths[i]));
        }
        for (int i = 0; i < table.getColumnCount(); i++) {
            javax.swing.table.TableColumn column = table.getColumnModel().getColumn(i);
            column.setMinWidth(table.getTableHeader().getDefaultRenderer().getTableCellRendererComponent(table,
                    column.getHeaderValue(), false, false, -1, i).getPreferredSize().width);
        }
    }

    /** Cards that are as tall as the one showing, instead of always as tall as the tallest. */
    static final class FittingCards extends CardLayout {
        @Override
        public Dimension preferredLayoutSize(Container parent) {
            for (Component c : parent.getComponents()) {
                if (c.isVisible()) {
                    Dimension d = c.getPreferredSize();
                    Insets in = parent.getInsets();
                    return new Dimension(d.width + in.left + in.right, d.height + in.top + in.bottom);
                }
            }
            return super.preferredLayoutSize(parent);
        }

        @Override
        public void show(Container parent, String name) {
            super.show(parent, name);
            if (parent instanceof JComponent c) {
                c.revalidate();
            }
        }
    }

    /**
     * Like {@link FlowLayout}, but without a gap around the outside, so rows line up with the fields
     * and headings above and below them, and it asks for the extra height when it has to wrap.
     */
    static final class RowLayout implements LayoutManager {
        private final int align;
        private final int hgap;
        private final int vgap;

        RowLayout(int align, int hgap, int vgap) {
            this.align = align;
            this.hgap = hgap;
            this.vgap = vgap;
        }

        @Override
        public void addLayoutComponent(String name, Component c) {
        }

        @Override
        public void removeLayoutComponent(Component c) {
        }

        @Override
        public Dimension preferredLayoutSize(Container parent) {
            // Always ask for the one-line width (or a wrapped row could never widen again), but for the
            // height it needs at the width it has.
            Dimension oneLine = arrange(parent, Integer.MAX_VALUE, false);
            return parent.getWidth() > 0
                    ? new Dimension(oneLine.width, arrange(parent, parent.getWidth(), false).height) : oneLine;
        }

        @Override
        public Dimension minimumLayoutSize(Container parent) {
            Dimension d = preferredLayoutSize(parent);
            Insets in = parent.getInsets();
            int widest = 0;
            for (Component c : parent.getComponents()) {
                if (c.isVisible()) {
                    widest = Math.max(widest, c.getPreferredSize().width);
                }
            }
            return new Dimension(widest + in.left + in.right, d.height);
        }

        @Override
        public void layoutContainer(Container parent) {
            Dimension d = arrange(parent, parent.getWidth(), true);
            if (d.height > parent.getHeight() && parent instanceof JComponent c
                    && !Integer.valueOf(parent.getWidth()).equals(c.getClientProperty(this))) {
                c.putClientProperty(this, parent.getWidth()); // ask once per width, so this can't loop
                SwingUtilities.invokeLater(c::revalidate);
            }
        }

        private Dimension arrange(Container parent, int width, boolean place) {
            Insets in = parent.getInsets();
            int room = width == Integer.MAX_VALUE ? width : width - in.left - in.right;
            int y = in.top;
            int widest = 0;
            java.util.List<Component> line = new java.util.ArrayList<>();
            int lineWidth = 0;
            boolean first = true;
            for (Component c : parent.getComponents()) {
                if (!c.isVisible()) {
                    continue;
                }
                int w = c.getPreferredSize().width;
                if (!line.isEmpty() && lineWidth + hgap + w > room) {
                    y += (first ? 0 : vgap) + placeLine(line, lineWidth, in.left, y + (first ? 0 : vgap), room, place);
                    first = false;
                    widest = Math.max(widest, lineWidth);
                    line.clear();
                    lineWidth = 0;
                }
                lineWidth += (line.isEmpty() ? 0 : hgap) + w;
                line.add(c);
            }
            if (!line.isEmpty()) {
                y += (first ? 0 : vgap) + placeLine(line, lineWidth, in.left, y + (first ? 0 : vgap), room, place);
                widest = Math.max(widest, lineWidth);
            }
            return new Dimension(widest + in.left + in.right, y + in.bottom);
        }

        private int placeLine(java.util.List<Component> line, int lineWidth, int left, int y, int room, boolean place) {
            int height = line.stream().mapToInt(c -> c.getPreferredSize().height).max().orElse(0);
            if (place) {
                int spare = Math.max(0, room - lineWidth);
                int x = left + (align == FlowLayout.RIGHT ? spare : align == FlowLayout.CENTER ? spare / 2 : 0);
                for (Component c : line) {
                    Dimension d = c.getPreferredSize();
                    c.setBounds(x, y + (height - d.height) / 2, Math.min(d.width, room), d.height);
                    x += d.width + hgap;
                }
            }
            return height;
        }
    }
}
