package com.lansync.ui;

import com.lansync.discovery.NetworkUtils;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PeerTableListener;
import com.lansync.protocol.PresenceStatus;

import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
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
import java.awt.FlowLayout;
import java.awt.Font;
import java.net.InetAddress;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Real-time Swing table of discovered and manually added LAN peers:
 * - Hides nodes running on this same machine by default (toggleable for 1-machine testing)
 * - Highlights unreachable/timed-out peers in red and displays an Offline banner on disconnect
 * - Preserves row selection across 2-second heartbeat refreshes
 */
public final class PeerTablePanel extends JPanel implements PeerTableListener {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private static final String HIDE_SAME_HOST_BASE_LABEL = "Hide nodes on this machine (remote LAN only)";

    private final PeerTableModel model = new PeerTableModel();
    private final JTable table = new JTable(model);
    private final JCheckBox hideSameHostCheck = new JCheckBox(HIDE_SAME_HOST_BASE_LABEL, true);
    private final JLabel offlineBanner = new JLabel(" ");

    private volatile Set<InetAddress> localAddresses = NetworkUtils.getAllLocalIpv4Addresses();
    private List<PeerInfo> latestRawSnapshot = List.of();
    private Consumer<PeerInfo> selectionListener;
    private BiConsumer<PeerInfo, String> peerRemovedListener;
    private volatile String selectedPeerUuid;
    private boolean updatingSelection = false;

    public PeerTablePanel() {
        setLayout(new BorderLayout(4, 4));
        setBorder(BorderFactory.createTitledBorder("LAN Peers (Realtime TTL 6s)"));

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        hideSameHostCheck.setToolTipText(
                "Checked: show only peers from other machines. Uncheck to test 2 nodes on the same machine."
        );
        hideSameHostCheck.addActionListener(e -> {
            String beforeUuid = selectedPeerUuid;
            applyFilterAndRender();
            if (beforeUuid != null && selectedPeerUuid == null && selectionListener != null) {
                selectionListener.accept(null);
            }
        });
        filterBar.add(hideSameHostCheck);
        add(filterBar, BorderLayout.NORTH);

        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(24);
        table.setFillsViewportHeight(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(115);
        table.getColumnModel().getColumn(1).setPreferredWidth(135);
        table.getColumnModel().getColumn(2).setPreferredWidth(80);
        table.getColumnModel().getColumn(3).setPreferredWidth(145);
        table.getColumnModel().getColumn(4).setPreferredWidth(60);
        table.getColumnModel().getColumn(5).setPreferredWidth(85);
        table.getColumnModel().getColumn(6).setPreferredWidth(75);
        table.getColumnModel().getColumn(7).setPreferredWidth(65);
        table.getColumnModel().getColumn(8).setPreferredWidth(65);

        table.getColumnModel().getColumn(0).setCellRenderer(new PresenceCellRenderer());
        table.getColumnModel().getColumn(6).setCellRenderer(new RttCellRenderer());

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

        offlineBanner.setOpaque(true);
        offlineBanner.setVisible(false);
        offlineBanner.setFont(offlineBanner.getFont().deriveFont(Font.BOLD, 12f));
        offlineBanner.setForeground(new Color(185, 28, 28));
        offlineBanner.setBackground(new Color(254, 242, 242));
        offlineBanner.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(248, 113, 113)),
                BorderFactory.createEmptyBorder(5, 8, 5, 8)
        ));
        add(offlineBanner, BorderLayout.SOUTH);
    }

    public void setSelectionListener(Consumer<PeerInfo> listener) {
        this.selectionListener = listener;
    }

    public void setPeerRemovedListener(BiConsumer<PeerInfo, String> listener) {
        this.peerRemovedListener = listener;
    }

    public void refreshLocalAddresses() {
        this.localAddresses = NetworkUtils.getAllLocalIpv4Addresses();
        SwingUtilities.invokeLater(this::applyFilterAndRender);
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
            this.latestRawSnapshot = snapshot == null ? List.of() : List.copyOf(snapshot);
            applyFilterAndRender();
        });
    }

    private void applyFilterAndRender() {
        boolean hideLocal = hideSameHostCheck.isSelected();
        Set<InetAddress> locals = this.localAddresses;
        List<PeerInfo> visible = new ArrayList<>();
        int hiddenLocalCount = 0;
        for (PeerInfo peer : latestRawSnapshot) {
            if (!peer.manual() && locals.contains(peer.address())) {
                if (hideLocal) {
                    hiddenLocalCount++;
                    continue;
                }
            }
            visible.add(peer);
        }
        hideSameHostCheck.setText(hiddenLocalCount > 0
                ? HIDE_SAME_HOST_BASE_LABEL + " — " + hiddenLocalCount + " hidden"
                : HIDE_SAME_HOST_BASE_LABEL);

        String prevUuid = selectedPeerUuid;
        updatingSelection = true;
        try {
            model.setPeers(visible);
            if (prevUuid != null) {
                int idx = model.indexOfUuid(prevUuid);
                if (idx >= 0) {
                    table.setRowSelectionInterval(idx, idx);
                } else {
                    selectedPeerUuid = null;
                }
            }
        } finally {
            updatingSelection = false;
        }
    }

    @Override
    public void onPeerAdded(PeerInfo peer) {
        SwingUtilities.invokeLater(() -> {
            if (offlineBanner.isVisible() && offlineBanner.getText().contains(peer.hostname())) {
                offlineBanner.setVisible(false);
            }
        });
    }

    @Override
    public void onPeerUpdated(PeerInfo peer) {
        // Handled via onPeerListChanged snapshot
    }

    @Override
    public void onPeerRemoved(PeerInfo peer, String reason) {
        SwingUtilities.invokeLater(() -> {
            boolean hideLocal = hideSameHostCheck.isSelected();
            if (!hideLocal || peer.manual() || !localAddresses.contains(peer.address())) {
                String time = TIME_FMT.format(Instant.now());
                offlineBanner.setText("● OFFLINE: " + peer.hostname() + " [" + peer.shortUuid()
                        + "] — Inactive / Disconnected (" + reason + ") at " + time);
                offlineBanner.setVisible(true);
            }
            if (peerRemovedListener != null) {
                peerRemovedListener.accept(peer, reason);
            }
        });
    }

    @Override
    public void onPeerListChanged(List<PeerInfo> snapshot) {
        setPeersSnapshot(snapshot);
    }

    private static boolean isPeerUnreachable(PeerInfo p) {
        return p.rttMs() < 0 && p.packetLossPercent() > 0.0;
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
                case 0 -> isPeerUnreachable(p) ? "UNREACHABLE" : p.status();
                case 1 -> p.hostname();
                case 2 -> p.shortUuid();
                case 3 -> p.endpointLabel();
                case 4 -> p.udpPort() <= 0 ? "-" : p.udpPort();
                case 5 -> p.osName();
                case 6 -> isPeerUnreachable(p) ? "TIMEOUT" : (p.rttMs() < 0 ? "-" : String.format("%.2f", p.rttMs()));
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
            label.setFont(label.getFont().deriveFont(Font.BOLD));
            if ("UNREACHABLE".equals(value)) {
                label.setText("● Unreachable");
                if (!isSelected) {
                    label.setForeground(new Color(185, 28, 28));
                }
            } else if (value instanceof PresenceStatus status) {
                label.setText("● " + status.getDisplayName());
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

    private static final class RttCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column
        ) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column
            );
            if ("TIMEOUT".equals(value)) {
                label.setFont(label.getFont().deriveFont(Font.BOLD));
                if (!isSelected) {
                    label.setForeground(new Color(185, 28, 28));
                }
            } else if (!isSelected) {
                label.setForeground(Color.BLACK);
            }
            return label;
        }
    }
}
