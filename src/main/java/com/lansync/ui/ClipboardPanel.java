package com.lansync.ui;

import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.transport.ClipboardAccessException;
import com.lansync.transport.ClipboardService;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.concurrent.ExecutorService;
import java.util.function.Supplier;

/**
 * Swing panel for LAN UTF-8 Clipboard Sync, auto-overwrite safety toggle,
 * 1 MiB / text-only validation feedback, and last-synced content preview.
 */
public final class ClipboardPanel extends JPanel implements ClipboardService.ClipboardListener {

    private static final int MAX_PREVIEW_CHARS = 16_384;

    private final ClipboardService clipboardService;
    private final Supplier<PeerInfo> selectedPeerSupplier;
    private final ExecutorService backgroundExecutor;

    private final JCheckBox autoOverwriteCheck = new JCheckBox("Auto-Overwrite Local Clipboard on LAN Sync", true);
    private final JCheckBox knownPeersOnlyCheck = new JCheckBox("Known LAN peers only", true);
    private final JLabel statusLabel = new JLabel(
            "Supports UTF-8 Text only (images/files rejected). Max payload: 1 MiB ("
                    + ProtocolConstants.MAX_FRAME_SIZE + " bytes)."
    );
    private final JTextArea previewArea = new JTextArea();
    private volatile String latestFullText = "";

    public ClipboardPanel(
            ClipboardService clipboardService,
            Supplier<PeerInfo> selectedPeerSupplier,
            ExecutorService backgroundExecutor
    ) {
        this.clipboardService = clipboardService;
        this.selectedPeerSupplier = selectedPeerSupplier;
        this.backgroundExecutor = backgroundExecutor;

        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel controls = new JPanel(new java.awt.GridLayout(3, 1, 4, 4));
        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JButton syncBtn = new JButton("Sync Clipboard -> Peer");
        JButton copyPreviewBtn = new JButton("Copy Preview");
        actionRow.add(syncBtn);
        actionRow.add(copyPreviewBtn);

        JPanel toggleRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        toggleRow.add(autoOverwriteCheck);
        knownPeersOnlyCheck.setToolTipText(
                "Blocks silent clipboard overwrite from unrecognized/new peers (text still appears in Preview below)."
        );
        clipboardService.setRequireKnownPeerForAutoOverwrite(knownPeersOnlyCheck.isSelected());
        toggleRow.add(knownPeersOnlyCheck);

        statusLabel.setForeground(new Color(71, 85, 105));
        controls.add(actionRow);
        controls.add(toggleRow);
        controls.add(statusLabel);
        add(controls, BorderLayout.NORTH);

        previewArea.setEditable(false);
        previewArea.setLineWrap(true);
        previewArea.setWrapStyleWord(true);
        previewArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        add(new JScrollPane(previewArea), BorderLayout.CENTER);

        autoOverwriteCheck.addActionListener(e -> {
            boolean enabled = autoOverwriteCheck.isSelected();
            clipboardService.setAutoOverwriteEnabled(enabled);
            knownPeersOnlyCheck.setEnabled(enabled);
        });
        knownPeersOnlyCheck.addActionListener(e ->
                clipboardService.setRequireKnownPeerForAutoOverwrite(knownPeersOnlyCheck.isSelected()));

        syncBtn.addActionListener(e -> onSyncClicked());
        copyPreviewBtn.addActionListener(e -> onCopyPreviewClicked());
    }

    private void onSyncClicked() {
        PeerInfo target = selectedPeerSupplier.get();
        if (target == null) {
            JOptionPane.showMessageDialog(this,
                    "Please select a peer from the Peer Table first.",
                    "No Peer Selected", JOptionPane.WARNING_MESSAGE);
            return;
        }

        backgroundExecutor.submit(() -> {
            try {
                clipboardService.syncLocalClipboardTo(target);
            } catch (ClipboardAccessException ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        ex.getMessage(),
                        "Clipboard Validation Rejected",
                        JOptionPane.WARNING_MESSAGE
                ));
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        "Failed to sync clipboard to " + target.hostname() + ": " + ex.getMessage(),
                        "Clipboard Sync Error",
                        JOptionPane.ERROR_MESSAGE
                ));
            }
        });
    }

    private void onCopyPreviewClicked() {
        if (latestFullText == null || latestFullText.isEmpty()) {
            return;
        }
        StringSelection sel = new StringSelection(latestFullText);
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, sel);
        statusLabel.setText("Copied preview (" + latestFullText.length() + " chars) to local System Clipboard.");
    }

    @Override
    public void onClipboardUpdate(ClipboardService.ClipboardUpdate update) {
        SwingUtilities.invokeLater(() -> {
            latestFullText = update.text();
            String display = update.text().length() > MAX_PREVIEW_CHARS
                    ? update.text().substring(0, MAX_PREVIEW_CHARS) + "\n\n... [truncated preview; full text = "
                    + update.utf8Bytes() + " UTF-8 bytes]"
                    : update.text();
            previewArea.setText(display);
            previewArea.setCaretPosition(0);

            String dir = update.inbound() ? "FROM" : "TO";
            statusLabel.setText(String.format("%s %s (%d UTF-8 B) — %s",
                    dir, update.peerName(), update.utf8Bytes(), update.note()));
        });
    }
}
