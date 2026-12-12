package com.lansync.ui;

import com.lansync.discovery.DiscoveryMode;
import com.lansync.discovery.DiscoveryService;
import com.lansync.discovery.NetworkInterfaceOption;
import com.lansync.discovery.NetworkUtils;
import com.lansync.monitor.LatencyMonitor;
import com.lansync.monitor.PresenceManager;
import com.lansync.monitor.UdpPingServer;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import com.lansync.transport.ClipboardService;
import com.lansync.transport.FileTransferService;
import com.lansync.transport.PacketRouter;
import com.lansync.transport.SystemClipboardAccessor;
import com.lansync.transport.TcpServer;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main Java Swing dashboard integrating Discovery, Latency/Presence Monitoring,
 * Clipboard Sync, Chunked File Transfer, and real-time Network Event Log.
 */
public final class MainFrame extends JFrame {

    private final NodeIdentity identity;
    private final ExecutorService sharedExecutor =
            TcpServer.createBoundedDaemonExecutor(TcpServer.DEFAULT_MAX_CONCURRENT_CONNECTIONS);
    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);
    private final Thread shutdownHook;
    private final NetworkEventLogPanel logPanel = new NetworkEventLogPanel();
    private final PresenceManager presenceManager;
    private final TcpServer tcpServer;
    private final UdpPingServer pingServer;
    private final DiscoveryService discoveryService;
    private final LatencyMonitor latencyMonitor;
    private final FileTransferService fileTransferService;
    private final ClipboardService clipboardService;

    private final PeerTablePanel peerTablePanel = new PeerTablePanel();
    private final HealthMonitorPanel healthMonitorPanel = new HealthMonitorPanel();
    private final FileTransferPanel fileTransferPanel;
    private final ClipboardPanel clipboardPanel;

    private final JComboBox<NetworkInterfaceOption> interfaceCombo = new JComboBox<>();
    private final JComboBox<DiscoveryMode> modeCombo = new JComboBox<>(DiscoveryMode.values());
    private final JComboBox<PresenceStatus> statusCombo = new JComboBox<>(PresenceStatus.values());
    private boolean refreshingUi = false;

    public MainFrame(String customNodeName) throws IOException {
        super("LAN Sync & Monitor (LANP v1)");

        String host = (customNodeName != null && !customNodeName.isBlank())
                ? customNodeName.trim()
                : NodeIdentity.generate().hostname();
        this.identity = NodeIdentity.generate(host, System.getProperty("os.name", "Unknown"));
        IdentityVerifier verifier = new IdentityVerifier();

        this.presenceManager = new PresenceManager(logPanel);
        PacketRouter router = new PacketRouter();
        this.tcpServer = new TcpServer(router, logPanel, sharedExecutor);
        this.pingServer = new UdpPingServer(identity.nodeUuid(), logPanel);

        int tcpPort = tcpServer.start(0);
        int udpPort = pingServer.start(0);

        NetworkInterfaceOption initialIf = NetworkUtils.selectDefaultInterface();
        this.discoveryService = new DiscoveryService(
                identity,
                tcpPort,
                udpPort,
                initialIf,
                DiscoveryMode.MULTICAST,
                presenceManager::getStatus,
                verifier,
                logPanel
        );
        presenceManager.setImmediateBeaconTrigger(discoveryService::triggerImmediateBeacon);

        this.latencyMonitor = new LatencyMonitor(pingServer, discoveryService.getNeighborTable(), logPanel);

        Path defaultSaveDir = Paths.get(System.getProperty("user.home"), "Downloads", "LanSync");
        this.fileTransferService = new FileTransferService(
                identity,
                () -> tcpPort,
                () -> udpPort,
                () -> discoveryService.getNeighborTable().getSnapshot(),
                presenceManager,
                verifier,
                defaultSaveDir,
                logPanel,
                sharedExecutor
        );
        fileTransferService.setApprovalHandler(req -> SwingFileApprovalDialog.promptOnEdt(this, req));
        fileTransferService.setPeerLearnedCallback(discoveryService.getNeighborTable()::learnPeerFromSignedTcp);
        fileTransferService.registerOn(router);

        this.clipboardService = new ClipboardService(
                identity,
                () -> tcpPort,
                () -> udpPort,
                () -> discoveryService.getNeighborTable().getSnapshot(),
                presenceManager,
                verifier,
                new SystemClipboardAccessor(),
                logPanel
        );
        clipboardService.setPeerLearnedCallback(discoveryService.getNeighborTable()::learnPeerFromSignedTcp);
        clipboardService.registerOn(router);

        this.fileTransferPanel = new FileTransferPanel(fileTransferService, peerTablePanel::getSelectedPeer);
        this.clipboardPanel = new ClipboardPanel(clipboardService, peerTablePanel::getSelectedPeer, sharedExecutor);

        wireListeners();
        buildLayout(tcpPort, udpPort, initialIf);
        discoveryService.start();

        this.shutdownHook = new Thread(() -> closeResources(false), "lanp-gui-shutdown");
        Runtime.getRuntime().addShutdownHook(this.shutdownHook);

        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                shutdown();
            }
        });

        setSize(1180, 760);
        setMinimumSize(new Dimension(960, 620));
        setLocationRelativeTo(null);
    }

    private void wireListeners() {
        discoveryService.getNeighborTable().addListener(peerTablePanel);
        latencyMonitor.addListener(healthMonitorPanel);
        fileTransferService.addListener(fileTransferPanel);
        clipboardService.addListener(clipboardPanel);

        peerTablePanel.setSelectionListener(selected -> {
            if (selected == null) {
                latencyMonitor.stopMonitoring();
                healthMonitorPanel.showSelectedPeer(null, null);
                return;
            }
            if (selected.udpPort() > 0) {
                latencyMonitor.startMonitoring(selected.nodeUuid());
            } else {
                latencyMonitor.stopMonitoring();
            }
            healthMonitorPanel.showSelectedPeer(selected, latencyMonitor.getStats(selected.nodeUuid()));
        });

        peerTablePanel.setPeerRemovedListener((removedPeer, reason) -> {
            if (removedPeer.nodeUuid().equals(latencyMonitor.getActiveTargetPeerUuid())) {
                latencyMonitor.stopMonitoring();
            }
            healthMonitorPanel.markPeerOffline(removedPeer, reason);
        });
    }

    private void buildLayout(int tcpPort, int udpPort, NetworkInterfaceOption initialIf) {
        setLayout(new BorderLayout(8, 8));

        JPanel topWrapper = new JPanel(new GridLayout(2, 1, 4, 4));
        topWrapper.setBorder(BorderFactory.createEmptyBorder(8, 10, 4, 10));

        JPanel identityBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 2));
        JLabel nodeLabel = new JLabel(
                "Node: " + identity.hostname() + " [" + identity.shortUuid() + "] | TCP: "
                        + tcpPort + " | UDP: " + udpPort
        );
        nodeLabel.setFont(nodeLabel.getFont().deriveFont(Font.BOLD, 13f));
        identityBar.add(nodeLabel);

        identityBar.add(new JLabel("Presence:"));
        statusCombo.setSelectedItem(presenceManager.getStatus());
        statusCombo.addActionListener(e -> {
            if (!refreshingUi && statusCombo.getSelectedItem() instanceof PresenceStatus st) {
                presenceManager.setStatus(st);
            }
        });
        identityBar.add(statusCombo);

        JButton manualPeerBtn = new JButton("+ Manual IP");
        manualPeerBtn.addActionListener(e -> showAddManualPeerDialog());
        identityBar.add(manualPeerBtn);

        JPanel netBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        netBar.add(new JLabel("Interface:"));
        populateInterfaces(initialIf);
        interfaceCombo.setPreferredSize(new Dimension(250, 26));
        interfaceCombo.addActionListener(e -> onInterfaceSelected());
        netBar.add(interfaceCombo);

        JButton refreshIfBtn = new JButton("Refresh");
        refreshIfBtn.addActionListener(e -> {
            populateInterfaces(discoveryService.getActiveInterface());
            peerTablePanel.refreshLocalAddresses();
        });
        netBar.add(refreshIfBtn);

        netBar.add(new JLabel("Discovery:"));
        modeCombo.setSelectedItem(discoveryService.getDiscoveryMode());
        modeCombo.addActionListener(e -> {
            if (!refreshingUi && modeCombo.getSelectedItem() instanceof DiscoveryMode mode) {
                discoveryService.setDiscoveryMode(mode);
            }
        });
        netBar.add(modeCombo);

        topWrapper.add(identityBar);
        topWrapper.add(netBar);
        add(topWrapper, BorderLayout.NORTH);

        // Right column: Health Monitor (top) + Button-styled Tabs for File Transfer & Clipboard Sync (bottom)
        ModeTabPanel actionTabs = new ModeTabPanel();
        actionTabs.addTab("File Transfer (64 KB / SHA-256)", fileTransferPanel);
        actionTabs.addTab("Clipboard Sync (UTF-8)", clipboardPanel);
        actionTabs.setMinimumSize(new Dimension(380, 180));

        healthMonitorPanel.setMinimumSize(new Dimension(380, 150));
        healthMonitorPanel.setPreferredSize(new Dimension(540, 175));

        JSplitPane rightSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, healthMonitorPanel, actionTabs);
        rightSplit.setResizeWeight(0.32);
        rightSplit.setDividerLocation(175);
        rightSplit.setContinuousLayout(true);
        rightSplit.setMinimumSize(new Dimension(380, 280));

        peerTablePanel.setMinimumSize(new Dimension(380, 280));
        peerTablePanel.setPreferredSize(new Dimension(540, 420));

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, peerTablePanel, rightSplit);
        mainSplit.setResizeWeight(0.48);
        mainSplit.setDividerLocation(540);
        mainSplit.setContinuousLayout(true);

        logPanel.setMinimumSize(new Dimension(400, 120));
        logPanel.setPreferredSize(new Dimension(1120, 160));

        JSplitPane verticalRoot = new JSplitPane(JSplitPane.VERTICAL_SPLIT, mainSplit, logPanel);
        verticalRoot.setResizeWeight(0.75);
        verticalRoot.setDividerLocation(500);
        verticalRoot.setContinuousLayout(true);
        add(verticalRoot, BorderLayout.CENTER);
    }

    private void populateInterfaces(NetworkInterfaceOption preferred) {
        refreshingUi = true;
        try {
            interfaceCombo.removeAllItems();
            List<NetworkInterfaceOption> options = NetworkUtils.listInterfaces(false, true);
            NetworkInterfaceOption toSelect = null;
            for (NetworkInterfaceOption opt : options) {
                interfaceCombo.addItem(opt);
                if (preferred != null
                        && opt.name().equals(preferred.name())
                        && opt.ipv4Address().equals(preferred.ipv4Address())) {
                    toSelect = opt;
                }
            }
            if (toSelect != null) {
                interfaceCombo.setSelectedItem(toSelect);
            }
        } catch (IOException ex) {
            logPanel.onNetworkEvent(NetworkEvent.now(
                    NetworkEventType.ERROR, "MainFrame", "Failed to list interfaces: " + ex.getMessage()
            ));
        } finally {
            refreshingUi = false;
        }
    }

    private void onInterfaceSelected() {
        if (refreshingUi) {
            return;
        }
        if (interfaceCombo.getSelectedItem() instanceof NetworkInterfaceOption opt) {
            sharedExecutor.submit(() -> {
                try {
                    discoveryService.switchInterface(opt);
                } catch (IOException ex) {
                    logPanel.onNetworkEvent(NetworkEvent.now(
                            NetworkEventType.ERROR, "MainFrame", "Interface switch failed: " + ex.getMessage()
                    ));
                }
            });
        }
    }

    private void showAddManualPeerDialog() {
        JTextField ipField = new JTextField("127.0.0.1");
        JTextField portField = new JTextField();
        JTextField nameField = new JTextField();

        JPanel form = new JPanel(new GridLayout(3, 2, 6, 6));
        form.add(new JLabel("Peer IPv4 Address:"));
        form.add(ipField);
        form.add(new JLabel("Peer TCP Port:"));
        form.add(portField);
        form.add(new JLabel("Display Name (optional):"));
        form.add(nameField);

        int res = JOptionPane.showConfirmDialog(
                this, form, "Add Manual Peer (Multicast Fallback)", JOptionPane.OK_CANCEL_OPTION
        );
        if (res != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            InetAddress addr = InetAddress.getByName(ipField.getText().trim());
            int port = Integer.parseInt(portField.getText().trim());
            PeerInfo added = discoveryService.addManualPeer(addr, port, nameField.getText());
            logPanel.onNetworkEvent(NetworkEvent.now(
                    NetworkEventType.NETWORK_CONFIG, "MainFrame",
                    "Added manual peer " + added.hostname() + " at " + added.endpointLabel()
            ));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Invalid IP or TCP Port: " + ex.getMessage(),
                    "Manual Peer Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    public void shutdown() {
        try {
            Runtime.getRuntime().removeShutdownHook(shutdownHook);
        } catch (IllegalStateException ignored) {
            // JVM is already shutting down
        }
        closeResources(true);
    }

    private void closeResources(boolean exitJvm) {
        if (!shuttingDown.compareAndSet(false, true)) {
            return;
        }
        try {
            discoveryService.close();
        } catch (IOException ignored) {
        }
        latencyMonitor.close();
        fileTransferService.close();
        try {
            pingServer.close();
        } catch (IOException ignored) {
        }
        try {
            tcpServer.close();
        } catch (IOException ignored) {
        }
        sharedExecutor.shutdownNow();
        if (exitJvm) {
            dispose();
            System.exit(0);
        }
    }
}
