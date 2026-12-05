package com.lansync.app;

import com.lansync.discovery.DiscoveryMode;
import com.lansync.discovery.DiscoveryService;
import com.lansync.discovery.NetworkInterfaceOption;
import com.lansync.discovery.NetworkUtils;
import com.lansync.monitor.LatencyMonitor;
import com.lansync.monitor.PresenceManager;
import com.lansync.monitor.UdpPingServer;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.LatencyStats;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import com.lansync.transport.PacketRouter;
import com.lansync.transport.TcpServer;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;

/**
 * Interactive CLI runner (Milestone 2 verification) for Discovery, TTL 6s, BYE, Presence, and UDP RTT Ping.
 */
public final class NetworkCliRunner {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private NetworkCliRunner() {
    }

    public static void run(String customNodeName) throws Exception {
        String host = (customNodeName != null && !customNodeName.isBlank())
                ? customNodeName.trim()
                : NodeIdentity.generate().hostname();
        NodeIdentity identity = NodeIdentity.generate(host, System.getProperty("os.name", "Unknown"));
        IdentityVerifier verifier = new IdentityVerifier();

        NetworkEventListener consoleEvents = event -> System.out.printf(
                "[%s] %-16s | %-15s | %s%n",
                TIME_FMT.format(event.timestamp()),
                event.type(),
                event.sourceModule(),
                event.message()
        );

        PacketRouter router = new PacketRouter();
        PresenceManager presenceManager = new PresenceManager(consoleEvents);
        NetworkInterfaceOption activeIf = NetworkUtils.selectDefaultInterface();

        try (TcpServer tcpServer = new TcpServer(router, consoleEvents);
             UdpPingServer pingServer = new UdpPingServer(identity.nodeUuid(), consoleEvents)) {

            int tcpPort = tcpServer.start(0);
            int udpPort = pingServer.start(0);

            try (DiscoveryService discovery = new DiscoveryService(
                         identity,
                         tcpPort,
                         udpPort,
                         activeIf,
                         DiscoveryMode.MULTICAST,
                         presenceManager::getStatus,
                         verifier,
                         consoleEvents);
                 LatencyMonitor latencyMonitor = new LatencyMonitor(
                         pingServer,
                         discovery.getNeighborTable(),
                         consoleEvents)) {

                presenceManager.setImmediateBeaconTrigger(discovery::triggerImmediateBeacon);
                discovery.start();

                Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                    try {
                        discovery.close();
                    } catch (Exception ignored) {
                    }
                }, "lanp-cli-shutdown"));

                String pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
                System.out.println("=================================================================");
                System.out.println("LAN Sync & Monitor CLI (Milestone 2 - Discovery + Latency)");
                System.out.println("PID: " + pid + " | Node: " + identity.hostname()
                        + " [" + identity.shortUuid() + "]");
                System.out.println("Interface: " + activeIf + " | Mode: " + discovery.getDiscoveryMode());
                System.out.println("TCP Port: " + tcpPort + " | UDP Ping Port: " + udpPort);
                System.out.println("Type 'help' for commands, 'quit' to send BYE and exit.");
                System.out.println("=================================================================");

                BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty()) {
                        continue;
                    }
                    String[] parts = trimmed.split("\\s+");
                    String cmd = parts[0].toLowerCase(Locale.ROOT);
                    try {
                        switch (cmd) {
                            case "help" -> printHelp();
                            case "peers" -> printPeers(discovery.getNeighborTable().getSnapshot());
                            case "ifaces" -> printInterfaces();
                            case "iface" -> switchInterface(parts, discovery);
                            case "mode" -> switchMode(parts, discovery);
                            case "status" -> changeStatus(parts, presenceManager);
                            case "ping" -> handlePing(parts, discovery, latencyMonitor);
                            case "stop" -> {
                                latencyMonitor.stopMonitoring();
                                System.out.println("Stopped continuous ping.");
                            }
                            case "stats" -> printStats(parts, discovery, latencyMonitor);
                            case "manual" -> addManual(parts, discovery);
                            case "quit", "exit" -> {
                                System.out.println("Sending BYE and shutting down...");
                                return;
                            }
                            default -> System.out.println("Unknown command '" + cmd + "'. Type 'help'.");
                        }
                    } catch (Exception ex) {
                        System.out.println("Command error: " + ex.getMessage());
                    }
                }
            }
        }
    }

    private static void printHelp() {
        System.out.println("""
                Commands:
                  peers                         List active peers in NeighborTable
                  ifaces                        List available IPv4 network interfaces
                  iface <index>                 Switch active discovery network interface
                  mode <multicast|broadcast|hybrid>  Change discovery transport mode
                  status <avail|busy|dnd>       Change PresenceStatus (broadcasts immediately)
                  ping <index|shortUuid>        Start continuous 1s UDP Unicast RTT ping
                  ping once <index|shortUuid>   Send a single UDP PING probe
                  stop                          Stop continuous ping
                  stats <index|shortUuid>       Show Min/Avg/Last RTT, Jitter, and Packet Loss
                  manual <ip> <tcpPort> [name]  Add manual peer fallback
                  quit                          Send BYE and exit cleanly (or use kill -9 to test 6s TTL)
                """);
    }

    private static void printPeers(List<PeerInfo> peers) {
        if (peers.isEmpty()) {
            System.out.println("(No peers discovered yet)");
            return;
        }
        System.out.printf("%-3s %-18s %-10s %-20s %-6s %-14s %-10s %-8s%n",
                "#", "Hostname", "UUID", "Endpoint", "UDP", "Status", "RTT(ms)", "Loss%");
        for (int i = 0; i < peers.size(); i++) {
            PeerInfo p = peers.get(i);
            String rtt = p.rttMs() < 0 ? "-" : String.format("%.2f", p.rttMs());
            String loss = String.format("%.1f%%", p.packetLossPercent());
            System.out.printf("%-3d %-18s %-10s %-20s %-6d %-14s %-10s %-8s%n",
                    i,
                    truncate(p.hostname(), 18),
                    p.shortUuid(),
                    p.endpointLabel(),
                    p.udpPort(),
                    p.status(),
                    rtt,
                    loss);
        }
    }

    private static void printInterfaces() throws Exception {
        List<NetworkInterfaceOption> options = NetworkUtils.listInterfaces(false, true);
        for (int i = 0; i < options.size(); i++) {
            System.out.printf("[%d] %s%n", i, options.get(i));
        }
    }

    private static void switchInterface(String[] parts, DiscoveryService discovery) throws Exception {
        if (parts.length < 2) {
            System.out.println("Usage: iface <index>");
            return;
        }
        int idx = Integer.parseInt(parts[1]);
        List<NetworkInterfaceOption> options = NetworkUtils.listInterfaces(false, true);
        if (idx < 0 || idx >= options.size()) {
            System.out.println("Index out of range (0.." + (options.size() - 1) + ")");
            return;
        }
        discovery.switchInterface(options.get(idx));
    }

    private static void switchMode(String[] parts, DiscoveryService discovery) {
        if (parts.length < 2) {
            System.out.println("Usage: mode <multicast|broadcast|hybrid>");
            return;
        }
        DiscoveryMode mode = switch (parts[1].toLowerCase(Locale.ROOT)) {
            case "multicast" -> DiscoveryMode.MULTICAST;
            case "broadcast" -> DiscoveryMode.BROADCAST_FALLBACK;
            case "hybrid" -> DiscoveryMode.HYBRID;
            default -> throw new IllegalArgumentException("Invalid mode: " + parts[1]);
        };
        discovery.setDiscoveryMode(mode);
    }

    private static void changeStatus(String[] parts, PresenceManager pm) {
        if (parts.length < 2) {
            System.out.println("Usage: status <avail|busy|dnd>");
            return;
        }
        PresenceStatus status = switch (parts[1].toLowerCase(Locale.ROOT)) {
            case "avail", "available" -> PresenceStatus.AVAILABLE;
            case "busy" -> PresenceStatus.BUSY;
            case "dnd", "do_not_disturb" -> PresenceStatus.DO_NOT_DISTURB;
            default -> throw new IllegalArgumentException("Invalid status: " + parts[1]);
        };
        pm.setStatus(status);
    }

    private static void handlePing(String[] parts, DiscoveryService discovery, LatencyMonitor monitor) throws Exception {
        if (parts.length < 2) {
            System.out.println("Usage: ping <index|shortUuid> OR ping once <index|shortUuid>");
            return;
        }
        boolean once = parts.length >= 3 && "once".equalsIgnoreCase(parts[1]);
        String selector = once ? parts[2] : parts[1];
        PeerInfo peer = findPeer(selector, discovery.getNeighborTable().getSnapshot());
        if (peer == null) {
            System.out.println("Peer not found: " + selector);
            return;
        }
        if (once) {
            LatencyMonitor.PingResult res = monitor.pingOnce(peer).get();
            if (res.success()) {
                System.out.printf("PONG from %s: RTT=%.2f ms, Avg=%.2f ms, Jitter=%.2f ms, Loss=%.1f%%%n",
                        peer.hostname(), res.rttMs(), res.stats().avgRttMs(),
                        res.stats().jitterMs(), res.stats().packetLossPercent());
            } else {
                System.out.printf("PING TIMEOUT for %s (Loss=%.1f%%)%n",
                        peer.hostname(), res.stats().packetLossPercent());
            }
        } else {
            monitor.startMonitoring(peer.nodeUuid());
            System.out.println("Started continuous 1s RTT monitoring for " + peer.hostname()
                    + " [" + peer.shortUuid() + "]. Run 'stats " + peer.shortUuid() + "' or 'stop'.");
        }
    }

    private static void printStats(String[] parts, DiscoveryService discovery, LatencyMonitor monitor) {
        if (parts.length < 2) {
            System.out.println("Usage: stats <index|shortUuid>");
            return;
        }
        PeerInfo peer = findPeer(parts[1], discovery.getNeighborTable().getSnapshot());
        if (peer == null) {
            System.out.println("Peer not found: " + parts[1]);
            return;
        }
        LatencyStats s = monitor.getStats(peer.nodeUuid());
        System.out.printf(
                "Stats for %s [%s]: Sent=%d, Recv=%d, Loss=%.1f%%, Min=%.2f ms, Avg=%.2f ms, Last=%.2f ms, Jitter=%.2f ms%n",
                peer.hostname(), peer.shortUuid(), s.sentCount(), s.receivedCount(),
                s.packetLossPercent(), s.minRttMs(), s.avgRttMs(), s.lastRttMs(), s.jitterMs()
        );
    }

    private static void addManual(String[] parts, DiscoveryService discovery) throws Exception {
        if (parts.length < 3) {
            System.out.println("Usage: manual <ip> <tcpPort> [name]");
            return;
        }
        InetAddress ip = InetAddress.getByName(parts[1]);
        int port = Integer.parseInt(parts[2]);
        String name = parts.length >= 4 ? parts[3] : null;
        PeerInfo added = discovery.addManualPeer(ip, port, name);
        System.out.println("Manual peer registered: " + added.hostname() + " at " + added.endpointLabel());
    }

    private static PeerInfo findPeer(String selector, List<PeerInfo> peers) {
        try {
            int idx = Integer.parseInt(selector);
            if (idx >= 0 && idx < peers.size()) {
                return peers.get(idx);
            }
        } catch (NumberFormatException ignored) {
        }
        for (PeerInfo p : peers) {
            if (p.nodeUuid().startsWith(selector) || p.hostname().equalsIgnoreCase(selector)) {
                return p;
            }
        }
        return null;
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 1) + "…";
    }
}
