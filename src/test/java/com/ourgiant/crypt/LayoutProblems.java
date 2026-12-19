package com.ourgiant.crypt;

import javax.swing.*;
import javax.swing.text.JTextComponent;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/** Finds text and controls that don't fit where they were laid out. */
final class LayoutProblems {

    private LayoutProblems() {
    }

    static List<String> in(Container root) {
        List<String> found = new ArrayList<>();
        walk(root, found);
        return found;
    }

    private static void walk(Container parent, List<String> found) {
        for (Component c : parent.getComponents()) {
            if (!c.isVisible()) {
                continue;
            }
            check(parent, c, found);
            // What scrolls is allowed to be larger than its viewport; tables and lists draw their own cells.
            if (c instanceof Container k && !(c instanceof JTable) && !(c instanceof JList) && !(c instanceof JComboBox)
                    && !(c instanceof JSpinner) && !(c instanceof JScrollBar) && !(c instanceof JSplitPane s && s.getDividerSize() < 0)) {
                walk(k, found);
            }
        }
    }

    private static void check(Container parent, Component c, List<String> found) {
        Dimension want = c.getPreferredSize();
        String what = name(c);
        if (parent instanceof SshPanels.Form && c instanceof JLabel && c.getX() > Ui.px(20)) {
            found.add(what + " is not at the left edge of its form: " + c.getX());
        }
        boolean scrolls = parent instanceof JViewport || SwingUtilities.getAncestorOfClass(JViewport.class, c) != null;
        if (!scrolls && !(parent instanceof JLayeredPane) && !c.getBounds().isEmpty()
                && !new Rectangle(0, 0, parent.getWidth(), parent.getHeight()).contains(c.getBounds())) {
            found.add(what + " sticks out of its parent: " + c.getBounds() + " in " + parent.getSize());
        }
        boolean hasText = c instanceof JLabel l && l.getText() != null && !l.getText().isBlank()
                || c instanceof AbstractButton b && b.getText() != null && !b.getText().isBlank();
        if (hasText && (c.getWidth() < want.width || c.getHeight() < want.height)) {
            found.add(what + " is cut off: " + c.getSize() + " but needs " + want);
        }
        boolean oneLine = c instanceof JTextField || c instanceof JComboBox || c instanceof JSpinner;
        boolean note = c instanceof JTextArea a && !scrolls && !a.isFocusable();
        if ((oneLine || note) && c.getHeight() < want.height) {
            found.add(what + " is too short: " + c.getHeight() + " but needs " + want.height);
        }
        if (oneLine && c.getWidth() < Ui.px(40)) {
            found.add(what + " is too narrow: " + c.getWidth());
        }
        if (c instanceof JScrollPane && (c.getWidth() < Ui.px(100) || c.getHeight() < Ui.px(40))) {
            found.add(what + " is too small to use: " + c.getSize());
        }
        if (c instanceof JTable t && t.getTableHeader() != null) {
            for (int i = 0; i < t.getColumnCount(); i++) {
                Component h = t.getTableHeader().getDefaultRenderer()
                        .getTableCellRendererComponent(t, t.getColumnModel().getColumn(i).getHeaderValue(), false, false, -1, i);
                if (t.getColumnModel().getColumn(i).getWidth() < h.getPreferredSize().width) {
                    found.add("column \"" + t.getColumnName(i) + "\" is cut off");
                }
            }
        }
    }

    private static String name(Component c) {
        String text = c instanceof JLabel l ? l.getText() : c instanceof AbstractButton b ? b.getText()
                : c instanceof JTextComponent t ? t.getText() : "";
        return c.getClass().getSimpleName() + (text == null || text.isBlank() ? "" : " \"" + text.strip().lines().findFirst().orElse("") + "\"");
    }
}
