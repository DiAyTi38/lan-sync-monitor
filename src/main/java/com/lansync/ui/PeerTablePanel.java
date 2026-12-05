package com.lansync.ui;

import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PeerTableListener;
import com.lansync.protocol.PresenceStatus;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Real-time Swing table of discovered and manually added LAN peers,
 * preserving selection across refreshes and coloring rows by PresenceStatus.
 */
public final class PeerTablePanel extends JPanel implements PeerTableListener {

    private final PeerTableModel model = new PeerTableModel();
    private final JTable table = new JTable(model);
    private Consumer<PeerInfo> selectionListener;
    private volatile String selectedPeerUuid;
    private boolean updatingSelection = false;

    public PeerTablePanel() {
        setLayout(new BorderLayout(4, 4));
        setBorder(BorderFactory.createTitledBorder("LAN Peers (Realtime TTL 6s)"));

        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(24);
        table.setFillsViewportHeight(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(110);
        table.getColumnModel().getColumn(1).setPreferredWidth(140);
        table.getColumnModel().getColumn(2).setPreferredWidth(80);
        table.getColumnModel().getColumn(3).setPreferredWidth(145);
        table.getColumnModel().getColumn(4).setPreferredWidth(60);
        table.getColumnModel().getColumn(5).setPreferredWidth(85);
        table.getColumnModel().getColumn(6).setPreferredWidth(75);
        table.getColumnModel().getColumn(7).setPreferredWidth(65);
        table.getColumnModel().getColumn(8).setPreferredWidth(65);

        table.getColumnModel().getColumn(0).setCellRenderer(new PresenceCellRenderer());

        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || updatingSelection) {
                return;
            }
            PeerInfo selected = getSelectedPeer();
            selectedPeerUuid = selected == null ? null : selected.nodeUuid();
            if (selectionListener != null) {
                selectionListener.accept(selected);
            }
        });

        add(new JScrollPane(table), BorderLayout.CENTER);
    }

    public void setSelectionListener(Consumer<PeerInfo> listener) {
        this.selectionListener = listener;
    }

    public PeerInfo getSelectedPeer() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        return model.getPeerAt(modelRow);
    }

    public void setPeersSnapshot(List<PeerInfo> snapshot) {
        SwingUtilities.invokeLater(() -> {
            String prevUuid = selectedPeerUuid;
            updatingSelection = true;
            try {
                model.setPeers(snapshot);
                if (prevUuid != null) {
                    int idx = model.indexOfUuid(prevUuid);
                    if (idx >= 0) {
                        table.setRowSelectionInterval(idx, idx);
                    } else {
                        selectedPeerUuid = null;
                        if (selectionListener != null) {
                            selectionListener.accept(null);
                        }
                    }
                }
            } finally {
                updatingSelection = false;
            }
        });
    }

    @Override
    public void onPeerAdded(PeerInfo peer) {
        // Handled via onPeerListChanged snapshot
    }

    @Override
    public void onPeerUpdated(PeerInfo peer) {
        // Handled via onPeerListChanged snapshot
    }

    @Override
    public void onPeerRemoved(PeerInfo peer, String reason) {
        // Handled via onPeerListChanged snapshot
    }

    @Override
    public void onPeerListChanged(List<PeerInfo> snapshot) {
        setPeersSnapshot(snapshot);
    }

    private static final class PeerTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {
                "Status", "Hostname", "Short ID", "IP : TCP", "UDP", "OS", "RTT (ms)", "Loss %", "Mode"
        };

        private final List<PeerInfo> rows = new ArrayList<>();

        void setPeers(List<PeerInfo> snapshot) {
            rows.clear();
            if (snapshot != null) {
                rows.addAll(snapshot);
            }
            fireTableDataChanged();
        }

        PeerInfo getPeerAt(int row) {
            return (row >= 0 && row < rows.size()) ? rows.get(row) : null;
        }

        int indexOfUuid(String uuid) {
            for (int i = 0; i < rows.size(); i++) {
                if (rows.get(i).nodeUuid().equals(uuid)) {
                    return i;
                }
            }
            return -1;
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
            PeerInfo p = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> p.status();
                case 1 -> p.hostname();
                case 2 -> p.shortUuid();
                case 3 -> p.endpointLabel();
                case 4 -> p.udpPort() <= 0 ? "-" : p.udpPort();
                case 5 -> p.osName();
                case 6 -> p.rttMs() < 0 ? "-" : String.format("%.2f", p.rttMs());
                case 7 -> String.format("%.1f%%", p.packetLossPercent());
                case 8 -> p.manual() ? "Manual" : "Auto";
                default -> "";
            };
        }
    }

    private static final class PresenceCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column
        ) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column
            );
            if (value instanceof PresenceStatus status) {
                label.setText("● " + status.getDisplayName());
                label.setFont(label.getFont().deriveFont(Font.BOLD));
                if (!isSelected) {
                    label.setForeground(switch (status) {
                        case AVAILABLE -> new Color(21, 128, 61);
                        case BUSY -> new Color(180, 83, 9);
                        case DO_NOT_DISTURB -> new Color(185, 28, 28);
                    });
                }
            }
            return label;
        }
    }
}
