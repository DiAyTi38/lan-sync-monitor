package com.lansync.ui;

import com.lansync.monitor.LatencyStatsListener;
import com.lansync.protocol.LatencyStats;
import com.lansync.protocol.PeerInfo;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.util.List;

/**
 * Displays live RTT, Min/Avg RTT, Jitter, Packet Loss, and a 30-sample RTT sparkline
 * for the currently selected Peer, including explicit UNREACHABLE and OFFLINE states.
 */
public final class HealthMonitorPanel extends JPanel implements LatencyStatsListener {

    private static final Color COLOR_OK = new Color(21, 128, 61);
    private static final Color COLOR_DANGER = new Color(185, 28, 28);

    private final JLabel targetLabel = new JLabel("Select a peer from the table to monitor RTT");
    private final JLabel lastRttLabel = new JLabel("Last: -");
    private final JLabel minRttLabel = new JLabel("Min: -");
    private final JLabel avgRttLabel = new JLabel("Avg: -");
    private final JLabel jitterLabel = new JLabel("Jitter: -");
    private final JLabel lossLabel = new JLabel("Loss: -");
    private final JLabel countsLabel = new JLabel("Sent/Recv: 0 / 0");
    private final SparklineCanvas sparkline = new SparklineCanvas();

    private volatile String activePeerUuid;
    private volatile String activePeerHeader = "";
    private boolean activePeerOffline = false;

    public HealthMonitorPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createTitledBorder("Health Monitor (UDP Unicast PING/PONG)"));

        targetLabel.setFont(targetLabel.getFont().deriveFont(Font.BOLD));
        add(targetLabel, BorderLayout.NORTH);

        JPanel metricsGrid = new JPanel(new GridLayout(2, 3, 8, 4));
        metricsGrid.add(lastRttLabel);
        metricsGrid.add(minRttLabel);
        metricsGrid.add(avgRttLabel);
        metricsGrid.add(jitterLabel);
        metricsGrid.add(lossLabel);
        metricsGrid.add(countsLabel);

        add(metricsGrid, BorderLayout.CENTER);
        sparkline.setPreferredSize(new Dimension(280, 65));
        add(sparkline, BorderLayout.SOUTH);
    }

    public void showSelectedPeer(PeerInfo peer, LatencyStats initialStats) {
        SwingUtilities.invokeLater(() -> {
            activePeerOffline = false;
            if (peer == null) {
                activePeerUuid = null;
                activePeerHeader = "";
                targetLabel.setForeground(Color.BLACK);
                targetLabel.setText("Select a peer from the table to monitor RTT");
                resetLabels();
                sparkline.setSamples(List.of());
                return;
            }
            activePeerUuid = peer.nodeUuid();
            if (peer.udpPort() <= 0) {
                activePeerHeader = peer.hostname() + " (Manual IP — UDP Ping unavailable until Beacon)";
                targetLabel.setForeground(Color.DARK_GRAY);
                targetLabel.setText(activePeerHeader);
                resetLabels();
                sparkline.setSamples(List.of());
                return;
            }
            activePeerHeader = "Monitoring: " + peer.hostname() + " [" + peer.shortUuid()
                    + "] UDP :" + peer.udpPort() + " (" + peer.status().getDisplayName() + ")";
            targetLabel.setForeground(Color.BLACK);
            targetLabel.setText(activePeerHeader);
            renderStats(initialStats);
        });
    }

    /**
     * Keeps an explicit red OFFLINE / INACTIVE status visible when the monitored peer
     * disappears due to kill -9 (6s TTL) or graceful BYE.
     */
    public void markPeerOffline(PeerInfo peer, String reason) {
        if (peer == null) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            if (peer.nodeUuid().equals(activePeerUuid)) {
                activePeerOffline = true;
                targetLabel.setForeground(COLOR_DANGER);
                targetLabel.setText("● OFFLINE / INACTIVE: " + peer.hostname() + " [" + peer.shortUuid()
                        + "] — " + reason);
                lastRttLabel.setForeground(COLOR_DANGER);
                lastRttLabel.setText("Last: OFFLINE");
            }
        });
    }

    @Override
    public void onLatencyUpdated(LatencyStats stats) {
        if (stats == null) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            if (stats.peerUuid().equals(activePeerUuid)) {
                renderStats(stats);
            }
        });
    }

    private void resetLabels() {
        lastRttLabel.setText("Last: -");
        lastRttLabel.setForeground(Color.BLACK);
        minRttLabel.setText("Min: -");
        avgRttLabel.setText("Avg: -");
        jitterLabel.setText("Jitter: -");
        lossLabel.setText("Loss: -");
        lossLabel.setForeground(Color.DARK_GRAY);
        countsLabel.setText("Sent/Recv: 0 / 0");
    }

    private void renderStats(LatencyStats stats) {
        if (stats == null) {
            resetLabels();
            return;
        }
        boolean timedOut = stats.sentCount() > 0 && stats.lastRttMs() < 0;
        if (!activePeerOffline) {
            if (timedOut) {
                targetLabel.setForeground(COLOR_DANGER);
                targetLabel.setText("⚠ UNREACHABLE / TIMEOUT: " + activePeerHeader);
                lastRttLabel.setText("Last: TIMEOUT");
                lastRttLabel.setForeground(COLOR_DANGER);
            } else {
                targetLabel.setForeground(Color.BLACK);
                if (!activePeerHeader.isEmpty()) {
                    targetLabel.setText(activePeerHeader);
                }
                lastRttLabel.setText(stats.lastRttMs() < 0
                        ? "Last: -"
                        : String.format("Last: %.2f ms", stats.lastRttMs()));
                lastRttLabel.setForeground(Color.BLACK);
            }
        }

        minRttLabel.setText(stats.minRttMs() < 0 ? "Min: -" : String.format("Min: %.2f ms", stats.minRttMs()));
        avgRttLabel.setText(stats.avgRttMs() < 0 ? "Avg: -" : String.format("Avg: %.2f ms", stats.avgRttMs()));
        jitterLabel.setText(String.format("Jitter: %.2f ms", stats.jitterMs()));
        lossLabel.setText(String.format("Loss: %.1f%%", stats.packetLossPercent()));
        lossLabel.setForeground(stats.packetLossPercent() > 0.0 ? COLOR_DANGER : COLOR_OK);
        countsLabel.setText("Sent/Recv: " + stats.sentCount() + " / " + stats.receivedCount());
        sparkline.setSamples(stats.recentRttsMs());
    }

    private static final class SparklineCanvas extends JPanel {
        private List<Double> samples = List.of();

        SparklineCanvas() {
            setBackground(new Color(248, 250, 252));
            setBorder(BorderFactory.createLineBorder(new Color(203, 213, 225)));
        }

        void setSamples(List<Double> samples) {
            this.samples = samples == null ? List.of() : samples;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (samples.isEmpty()) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int w = getWidth() - 12;
                int h = getHeight() - 12;
                if (w <= 10 || h <= 10) {
                    return;
                }

                double maxRtt = 1.0;
                for (Double s : samples) {
                    if (s != null && s > maxRtt) {
                        maxRtt = s;
                    }
                }

                int count = samples.size();
                int barWidth = Math.max(4, w / Math.max(1, count) - 2);
                for (int i = 0; i < count; i++) {
                    double val = samples.get(i);
                    int x = 6 + (i * w) / Math.max(1, count);
                    if (val < 0) {
                        g2.setColor(new Color(220, 38, 38));
                        g2.fillRect(x, 6, barWidth, h);
                    } else {
                        int barH = Math.max(3, (int) Math.round((val / maxRtt) * h));
                        g2.setColor(new Color(37, 99, 235));
                        g2.fillRect(x, 6 + (h - barH), barWidth, barH);
                    }
                }
            } finally {
                g2.dispose();
            }
        }
    }
}
