package com.lansync.ui;

import com.lansync.transport.FileRiskAssessment;
import com.lansync.transport.FileSafety;
import com.lansync.transport.IncomingFileRequest;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Modal Swing approval dialog with an 85-second auto-reject countdown timer
 * synchronized beneath the 90-second TCP transfer socket timeout, plus elevated
 * anti-social-engineering safeguards (warning banner, 3-second cooldown, explicit
 * confirmation checkbox, and Reject as default action) for executables/suspicious files.
 */
public final class SwingFileApprovalDialog extends JDialog {

    private static final int AUTO_REJECT_SECONDS = 85;
    private static final int HIGH_RISK_COOLDOWN_SECONDS = 3;

    private final AtomicBoolean accepted = new AtomicBoolean(false);
    private final Timer countdownTimer;

    private SwingFileApprovalDialog(JFrame owner, IncomingFileRequest request) {
        super(
                owner,
                request.requiresElevatedConfirmation()
                        ? "SECURITY ALERT - Incoming High-Risk File"
                        : "Incoming File Transfer Request",
                true
        );
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout(12, 12));
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JPanel infoPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 8);
        gbc.anchor = GridBagConstraints.WEST;

        int row = 0;
        addRow(infoPanel, gbc, row++, "Sender:",
                request.senderName() + " [" + request.senderShortUuid() + "] @ "
                        + request.remoteAddress().getHostAddress());
        addRow(infoPanel, gbc, row++, "Sender Ports:",
                "TCP " + request.senderTcpPort() + " / UDP " + request.senderUdpPort());
        addRow(infoPanel, gbc, row++, "File Name:", request.sanitizedFileName());
        addRow(infoPanel, gbc, row++, "File Size:", formatBytes(request.fileSizeBytes()));

        FileRiskAssessment risk = request.riskAssessment();
        addRiskRow(infoPanel, gbc, row++, risk);

        if (request.willQuarantineOnAccept()) {
            addRow(infoPanel, gbc, row++, "Save Location:",
                    FileSafety.QUARANTINE_FOLDER_NAME + "/ (non-executable / MotW protected)");
        }

        List<String> allWarnings = collectWarnings(request);
        boolean elevated = request.requiresElevatedConfirmation();
        JCheckBox riskConfirmCheck = new JCheckBox(
                "I trust this sender and understand this file may execute code or contain malware"
        );
        riskConfirmCheck.setFont(riskConfirmCheck.getFont().deriveFont(Font.BOLD));

        if (!allWarnings.isEmpty()) {
            JPanel warnBox = new JPanel();
            warnBox.setLayout(new BoxLayout(warnBox, BoxLayout.Y_AXIS));
            warnBox.setOpaque(true);
            Color fg = elevated ? new Color(153, 27, 27) : new Color(146, 64, 14);
            Color bg = elevated ? new Color(254, 242, 242) : new Color(255, 251, 235);
            Color border = elevated ? new Color(239, 68, 68) : new Color(245, 158, 11);
            warnBox.setBackground(bg);
            warnBox.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(border, elevated ? 2 : 1),
                    BorderFactory.createEmptyBorder(8, 10, 8, 10)
            ));

            JLabel title = new JLabel(elevated
                    ? "SECURITY WARNING - DO NOT ACCEPT UNLESS EXPECTED:"
                    : "SAFETY NOTICE:");
            title.setForeground(fg);
            title.setFont(title.getFont().deriveFont(Font.BOLD));
            warnBox.add(title);

            for (String w : allWarnings) {
                JLabel item = new JLabel("• " + w);
                item.setForeground(fg);
                warnBox.add(item);
            }

            gbc.gridx = 0;
            gbc.gridy = row++;
            gbc.gridwidth = 2;
            gbc.fill = GridBagConstraints.HORIZONTAL;
            gbc.weightx = 1.0;
            infoPanel.add(warnBox, gbc);
            gbc.fill = GridBagConstraints.NONE;
            gbc.weightx = 0.0;
        }

        if (elevated) {
            gbc.gridx = 0;
            gbc.gridy = row++;
            gbc.gridwidth = 2;
            infoPanel.add(riskConfirmCheck, gbc);
        }

        root.add(infoPanel, BorderLayout.CENTER);

        AtomicInteger remainingSec = new AtomicInteger(AUTO_REJECT_SECONDS);
        AtomicInteger cooldownSec = new AtomicInteger(elevated ? HIGH_RISK_COOLDOWN_SECONDS : 0);

        JLabel countdownLabel = new JLabel("Auto-rejecting in " + remainingSec.get() + "s");
        countdownLabel.setForeground(new Color(90, 90, 90));

        JButton acceptBtn = new JButton(elevated ? "Accept (" + cooldownSec.get() + "s)" : "Accept");
        JButton rejectBtn = new JButton("Reject");
        acceptBtn.setBackground(elevated ? new Color(220, 38, 38) : new Color(22, 163, 74));

        Runnable updateAcceptState = () -> {
            if (!elevated) {
                acceptBtn.setEnabled(true);
                return;
            }
            int cd = cooldownSec.get();
            if (cd > 0) {
                acceptBtn.setText("Accept (" + cd + "s)");
                acceptBtn.setEnabled(false);
            } else {
                acceptBtn.setText(request.willQuarantineOnAccept() ? "Accept to Quarantine" : "Accept Anyway");
                acceptBtn.setEnabled(riskConfirmCheck.isSelected());
            }
        };
        updateAcceptState.run();
        riskConfirmCheck.addActionListener(e -> updateAcceptState.run());

        JPanel buttonBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttonBar.add(countdownLabel);
        buttonBar.add(rejectBtn);
        buttonBar.add(acceptBtn);
        root.add(buttonBar, BorderLayout.SOUTH);

        this.countdownTimer = new Timer(1_000, e -> {
            int left = remainingSec.decrementAndGet();
            if (cooldownSec.get() > 0) {
                cooldownSec.decrementAndGet();
                updateAcceptState.run();
            }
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
        // Reject is always the default action so pressing Enter reflexively cannot accept a risky file
        getRootPane().setDefaultButton(rejectBtn);
        pack();
        setMinimumSize(new java.awt.Dimension(500, getHeight()));
        setLocationRelativeTo(owner);
        countdownTimer.start();
    }

    private static List<String> collectWarnings(IncomingFileRequest request) {
        List<String> warnings = new ArrayList<>();
        if (request.assessment() != null && request.assessment().hasWarning()) {
            warnings.add(request.assessment().warningMessage());
        }
        warnings.addAll(request.riskAssessment().warnings());
        return warnings;
    }

    private static void addRiskRow(JPanel panel, GridBagConstraints gbc, int row, FileRiskAssessment risk) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 1;
        JLabel k = new JLabel("File Risk:");
        k.setFont(k.getFont().deriveFont(Font.BOLD));
        panel.add(k, gbc);

        gbc.gridx = 1;
        JLabel v = new JLabel(risk.riskLevel().getLabel());
        v.setFont(v.getFont().deriveFont(Font.BOLD));
        v.setForeground(switch (risk.riskLevel()) {
            case LOW -> new Color(21, 128, 61);
            case MEDIUM -> new Color(180, 83, 9);
            case HIGH -> new Color(185, 28, 28);
        });
        panel.add(v, gbc);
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
