package com.lansync.ui;

import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JToggleButton;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;

/**
 * Custom button-styled tab switcher using CardLayout so active/inactive tabs look like
 * clear, clickable buttons across both Windows 11 and macOS Look &amp; Feels.
 */
public final class ModeTabPanel extends JPanel {

    private final CardLayout cardLayout = new CardLayout();
    private final JPanel contentPanel = new JPanel(cardLayout);
    private final JPanel tabBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
    private final ButtonGroup buttonGroup = new ButtonGroup();
    private int tabCount = 0;

    public ModeTabPanel() {
        setLayout(new BorderLayout());
        tabBar.setBackground(new Color(248, 250, 252));
        tabBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, new Color(203, 213, 225)));
        add(tabBar, BorderLayout.NORTH);
        add(contentPanel, BorderLayout.CENTER);
    }

    public void addTab(String title, JComponent content) {
        String key = "tab-" + tabCount;
        TabSwitchButton btn = new TabSwitchButton(title);
        btn.addActionListener(e -> cardLayout.show(contentPanel, key));
        buttonGroup.add(btn);
        tabBar.add(btn);
        contentPanel.add(content, key);

        if (tabCount == 0) {
            btn.setSelected(true);
            cardLayout.show(contentPanel, key);
        }
        tabCount++;
    }

    private static final class TabSwitchButton extends JToggleButton {

        private static final Color ACTIVE_BG = new Color(37, 99, 235);
        private static final Color ACTIVE_BORDER = new Color(29, 78, 216);
        private static final Color INACTIVE_BG = new Color(241, 245, 249);
        private static final Color HOVER_BG = new Color(226, 232, 240);
        private static final Color INACTIVE_BORDER = new Color(148, 163, 184);
        private static final Color INACTIVE_FG = new Color(30, 41, 59);

        TabSwitchButton(String text) {
            super(text);
            setFocusPainted(false);
            setContentAreaFilled(false);
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder(7, 14, 7, 14));
            setFont(getFont().deriveFont(Font.BOLD, 12.5f));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setRolloverEnabled(true);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                boolean selected = isSelected();
                boolean hover = getModel().isRollover();

                Color bg = selected ? ACTIVE_BG : (hover ? HOVER_BG : INACTIVE_BG);
                Color border = selected ? ACTIVE_BORDER : INACTIVE_BORDER;
                setForeground(selected ? Color.WHITE : INACTIVE_FG);

                int w = getWidth();
                int h = getHeight();
                g2.setColor(bg);
                g2.fillRoundRect(0, 0, w - 1, h - 1, 8, 8);
                g2.setColor(border);
                g2.drawRoundRect(0, 0, w - 1, h - 1, 8, 8);
            } finally {
                g2.dispose();
            }
            super.paintComponent(g);
        }
    }
}
