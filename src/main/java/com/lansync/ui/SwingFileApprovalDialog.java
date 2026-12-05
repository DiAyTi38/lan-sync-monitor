package com.lansync.ui;

import com.lansync.transport.IncomingFileRequest;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Modal Swing approval dialog with an 85-second auto-reject countdown timer
 * synchronized beneath the 90-second TCP transfer socket timeout.
 */
public final class SwingFileApprovalDialog extends JDialog {

    private static final int AUTO_REJECT_SECONDS = 85;

    private final AtomicBoolean accepted = new AtomicBoolean(false);
    private final Timer countdownTimer;

    private SwingFileApprovalDialog(JFrame owner, IncomingFileRequest request) {
        super(owner, "Incoming File Transfer Request", true);
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout(12, 12));
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JPanel infoPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 8);
        gbc.anchor = GridBagConstraints.WEST;

        addRow(infoPanel, gbc, 0, "Sender:",
                request.senderName() + " [" + request.senderShortUuid() + "] @ "
                        + request.remoteAddress().getHostAddress());
        addRow(infoPanel, gbc, 1, "Sender Ports:",
                "TCP " + request.senderTcpPort() + " / UDP " + request.senderUdpPort());
        addRow(infoPanel, gbc, 2, "File Name:", request.sanitizedFileName());
        addRow(infoPanel, gbc, 3, "File Size:", formatBytes(request.fileSizeBytes()));

        if (request.assessment().hasWarning()) {
            JLabel warn = new JLabel("SECURITY WARNING: " + request.assessment().warningMessage());
            warn.setForeground(new Color(180, 35, 24));
            warn.setFont(warn.getFont().deriveFont(Font.BOLD));
            gbc.gridx = 0;
            gbc.gridy = 4;
            gbc.gridwidth = 2;
            infoPanel.add(warn, gbc);
        }

        root.add(infoPanel, BorderLayout.CENTER);

        AtomicInteger remainingSec = new AtomicInteger(AUTO_REJECT_SECONDS);
        JLabel countdownLabel = new JLabel("Auto-rejecting in " + remainingSec.get() + "s");
        countdownLabel.setForeground(new Color(90, 90, 90));

        JButton acceptBtn = new JButton("Accept");
        JButton rejectBtn = new JButton("Reject");
        acceptBtn.setBackground(new Color(22, 163, 74));

        JPanel buttonBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttonBar.add(countdownLabel);
        buttonBar.add(rejectBtn);
        buttonBar.add(acceptBtn);
        root.add(buttonBar, BorderLayout.SOUTH);

        this.countdownTimer = new Timer(1_000, e -> {
            int left = remainingSec.decrementAndGet();
            if (left <= 0) {
                accepted.set(false);
                closeDialog();
            } else {
                countdownLabel.setText("Auto-rejecting in " + left + "s");
            }
        });

        acceptBtn.addActionListener(e -> {
            accepted.set(true);
            closeDialog();
        });
        rejectBtn.addActionListener(e -> {
            accepted.set(false);
            closeDialog();
        });
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                accepted.set(false);
                closeDialog();
            }
        });

        setContentPane(root);
        pack();
        setMinimumSize(new java.awt.Dimension(460, getHeight()));
        setLocationRelativeTo(owner);
        countdownTimer.start();
    }

    private void closeDialog() {
        countdownTimer.stop();
        dispose();
    }

    public static boolean promptOnEdt(JFrame owner, IncomingFileRequest request) {
        if (SwingUtilities.isEventDispatchThread()) {
            SwingFileApprovalDialog dlg = new SwingFileApprovalDialog(owner, request);
            dlg.setVisible(true);
            return dlg.accepted.get();
        }
        AtomicBoolean result = new AtomicBoolean(false);
        try {
            SwingUtilities.invokeAndWait(() -> {
                SwingFileApprovalDialog dlg = new SwingFileApprovalDialog(owner, request);
                dlg.setVisible(true);
                result.set(dlg.accepted.get());
            });
        } catch (Exception e) {
            return false;
        }
        return result.get();
    }

    private static void addRow(JPanel panel, GridBagConstraints gbc, int row, String label, String value) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 1;
        JLabel k = new JLabel(label);
        k.setFont(k.getFont().deriveFont(Font.BOLD));
        panel.add(k, gbc);

        gbc.gridx = 1;
        panel.add(new JLabel(value), gbc);
    }

    static String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double kb = bytes / 1024.0;
        if (kb < 1024.0) {
            return String.format("%.1f KB (%d B)", kb, bytes);
        }
        double mb = kb / 1024.0;
        if (mb < 1024.0) {
            return String.format("%.2f MB (%d B)", mb, bytes);
        }
        return String.format("%.2f GB (%d B)", mb / 1024.0, bytes);
    }
}
