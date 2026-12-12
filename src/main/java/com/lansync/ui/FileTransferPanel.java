package com.lansync.ui;

import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import com.lansync.transport.FileReceivePolicy;
import com.lansync.transport.FileRiskAssessment;
import com.lansync.transport.FileSafety;
import com.lansync.transport.FileTransferListener;
import com.lansync.transport.FileTransferService;
import com.lansync.transport.FileTransferSnapshot;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Swing panel for sending files, choosing save directory, monitoring transfer progress/SHA-256,
 * and cancelling active transfers.
 */
public final class FileTransferPanel extends JPanel implements FileTransferListener {

    private final FileTransferService transferService;
    private final Supplier<PeerInfo> selectedPeerSupplier;
    private final TransferTableModel model = new TransferTableModel();
    private final JTable table = new JTable(model);
    private final JLabel saveDirLabel = new JLabel();
    private final JComboBox<FileReceivePolicy> policyCombo = new JComboBox<>(FileReceivePolicy.values());

    public FileTransferPanel(FileTransferService transferService, Supplier<PeerInfo> selectedPeerSupplier) {
        this.transferService = transferService;
        this.selectedPeerSupplier = selectedPeerSupplier;

        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel topBar = new JPanel(new BorderLayout(8, 4));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JButton sendBtn = new JButton("Send File...");
        JButton saveDirBtn = new JButton("Save Folder...");
        JButton cancelBtn = new JButton("Cancel");

        buttons.add(sendBtn);
        buttons.add(saveDirBtn);
        buttons.add(cancelBtn);

        JPanel policyRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        policyRow.add(new JLabel("Receive Policy:"));
        policyCombo.setSelectedItem(transferService.getReceivePolicy());
        policyCombo.setToolTipText(
                "Controls how this node handles incoming executables/scripts. Spoofed Magic Bytes are always blocked."
        );
        policyCombo.addActionListener(e -> {
            if (policyCombo.getSelectedItem() instanceof FileReceivePolicy selected) {
                transferService.setReceivePolicy(selected);
            }
        });
        policyRow.add(policyCombo);

        updateSaveDirLabel(transferService.getSaveDirectory());
        topBar.add(buttons, BorderLayout.NORTH);
        topBar.add(policyRow, BorderLayout.CENTER);
        topBar.add(saveDirLabel, BorderLayout.SOUTH);
        add(topBar, BorderLayout.NORTH);

        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(24);
        table.setFillsViewportHeight(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(55);
        table.getColumnModel().getColumn(1).setPreferredWidth(150);
        table.getColumnModel().getColumn(2).setPreferredWidth(110);
        table.getColumnModel().getColumn(3).setPreferredWidth(85);
        table.getColumnModel().getColumn(4).setPreferredWidth(70);
        table.getColumnModel().getColumn(5).setPreferredWidth(80);
        table.getColumnModel().getColumn(6).setPreferredWidth(230);
        add(new JScrollPane(table), BorderLayout.CENTER);

        sendBtn.addActionListener(e -> onSendFileClicked());
        saveDirBtn.addActionListener(e -> onChooseSaveDirClicked());
        cancelBtn.addActionListener(e -> onCancelClicked());
    }

    private void onSendFileClicked() {
        PeerInfo target = selectedPeerSupplier.get();
        if (target == null) {
            JOptionPane.showMessageDialog(this,
                    "Please select a peer from the Peer Table first.",
                    "No Peer Selected", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (target.status() == PresenceStatus.BUSY || target.status() == PresenceStatus.DO_NOT_DISTURB) {
            String msg = target.status() == PresenceStatus.DO_NOT_DISTURB
                    ? target.hostname() + " is in DO NOT DISTURB mode and will likely auto-reject. Send anyway?"
                    : target.hostname() + " is currently BUSY. Send file anyway?";
            int choice = JOptionPane.showConfirmDialog(this, msg, "Peer Presence Notice", JOptionPane.YES_NO_OPTION);
            if (choice != JOptionPane.YES_OPTION) {
                return;
            }
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select File to Send to " + target.hostname());
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            File selected = chooser.getSelectedFile();
            if (selected != null) {
                String name = selected.getName();
                FileRiskAssessment risk = FileSafety.assessFileNameRisk(name, FileSafety.sanitizeFileName(name));
                if (risk.isHighRisk()) {
                    int confirm = JOptionPane.showConfirmDialog(
                            this,
                            "'" + name + "' is flagged as a HIGH-RISK executable/script file ("
                                    + risk.summaryText() + ").\n"
                                    + "The receiver may block or quarantine it based on their security policy.\n\n"
                                    + "Send this file anyway?",
                            "Executable File Notice",
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE
                    );
                    if (confirm != JOptionPane.YES_OPTION) {
                        return;
                    }
                }
                transferService.sendFileAsync(target, selected.toPath());
            }
        }
    }

    private void onChooseSaveDirClicked() {
        JFileChooser chooser = new JFileChooser(transferService.getSaveDirectory().toFile());
        chooser.setDialogTitle("Choose Default Download Directory");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            File dir = chooser.getSelectedFile();
            if (dir != null) {
                Path p = dir.toPath();
                transferService.setSaveDirectory(p);
                updateSaveDirLabel(p);
            }
        }
    }

    private void onCancelClicked() {
        int row = table.getSelectedRow();
        if (row < 0) {
            JOptionPane.showMessageDialog(this, "Select an active transfer row to cancel.",
                    "No Transfer Selected", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        FileTransferSnapshot snap = model.getAt(row);
        if (snap == null || snap.isTerminal()) {
            JOptionPane.showMessageDialog(this, "This transfer is already finished.",
                    "Cannot Cancel", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        transferService.cancelTransfer(snap.transferId(), "Cancelled from UI");
    }

    private void updateSaveDirLabel(Path dir) {
        saveDirLabel.setText("Save directory: " + dir.toAbsolutePath().normalize());
    }

    @Override
    public void onTransferUpdated(FileTransferSnapshot snapshot) {
        SwingUtilities.invokeLater(() -> model.upsert(snapshot));
    }

    private static final class TransferTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {
                "Dir", "File", "Peer", "Size", "Progress", "Speed", "State / Detail"
        };

        private final Map<String, FileTransferSnapshot> orderedMap = new LinkedHashMap<>();
        private final List<FileTransferSnapshot> rows = new ArrayList<>();

        void upsert(FileTransferSnapshot snapshot) {
            orderedMap.put(snapshot.transferId(), snapshot);
            rows.clear();
            List<FileTransferSnapshot> all = new ArrayList<>(orderedMap.values());
            for (int i = all.size() - 1; i >= 0; i--) {
                rows.add(all.get(i));
            }
            fireTableDataChanged();
        }

        FileTransferSnapshot getAt(int row) {
            return (row >= 0 && row < rows.size()) ? rows.get(row) : null;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            FileTransferSnapshot s = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> s.direction() == FileTransferSnapshot.Direction.SEND ? "SEND" : "RECV";
                case 1 -> s.fileName();
                case 2 -> s.peerName();
                case 3 -> SwingFileApprovalDialog.formatBytes(s.totalBytes());
                case 4 -> String.format("%.1f%%", s.progressPercent());
                case 5 -> s.speedBytesPerSec() <= 0 ? "-" : String.format("%.2f MB/s", s.speedMegaBytesPerSec());
                case 6 -> formatStateDetail(s);
                default -> "";
            };
        }

        private static String formatStateDetail(FileTransferSnapshot s) {
            if (s.state() == FileTransferSnapshot.TransferState.COMPLETED && !s.sha256Hex().isEmpty()) {
                String shortHash = s.sha256Hex().length() > 12 ? s.sha256Hex().substring(0, 12) : s.sha256Hex();
                boolean quarantined = s.statusMessage() != null && s.statusMessage().startsWith("Quarantined");
                String prefix = quarantined ? "QUARANTINED" : "COMPLETED";
                return prefix + " (SHA-256: " + shortHash + "...)";
            }
            return s.state() + " - " + (s.statusMessage() == null ? "" : s.statusMessage());
        }
    }
}
