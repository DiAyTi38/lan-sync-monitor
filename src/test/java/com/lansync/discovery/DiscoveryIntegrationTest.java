package com.lansync.discovery;

import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.ProtocolConstants;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiscoveryIntegrationTest {

    @Test
    void twoNodesOnSameHostDiscoverUpdatePresenceAndByeViaMulticast() throws Exception {
        NetworkInterfaceOption nif = NetworkUtils.selectDefaultInterface();
        InetAddress group = InetAddress.getByName(ProtocolConstants.MULTICAST_GROUP);
        int testDiscoveryPort = 18888;

        NodeIdentity id1 = NodeIdentity.generate("Node-Alpha", "macOS");
        NodeIdentity id2 = NodeIdentity.generate("Node-Beta", "macOS");
        AtomicReference<PresenceStatus> status1 = new AtomicReference<>(PresenceStatus.AVAILABLE);
        AtomicReference<PresenceStatus> status2 = new AtomicReference<>(PresenceStatus.AVAILABLE);

        try (DiscoveryService node1 = new DiscoveryService(
                     id1, 5101, 5102, group, testDiscoveryPort, nif,
                     DiscoveryMode.MULTICAST, status1::get, new IdentityVerifier(), null);
             DiscoveryService node2 = new DiscoveryService(
                     id2, 5201, 5202, group, testDiscoveryPort, nif,
                     DiscoveryMode.MULTICAST, status2::get, new IdentityVerifier(), null)) {

            node1.start();
            node2.start();

            long deadline = System.currentTimeMillis() + 5_000;
            while (System.currentTimeMillis() < deadline) {
                if (node1.getNeighborTable().getPeer(id2.nodeUuid()) != null
                        && node2.getNeighborTable().getPeer(id1.nodeUuid()) != null) {
                    break;
                }
                Thread.sleep(50);
            }

            PeerInfo seenBy1 = node1.getNeighborTable().getPeer(id2.nodeUuid());
            PeerInfo seenBy2 = node2.getNeighborTable().getPeer(id1.nodeUuid());
            assertNotNull(seenBy1, "Node 1 must discover Node 2 on same host");
            assertNotNull(seenBy2, "Node 2 must discover Node 1 on same host");
            assertEquals(PresenceStatus.AVAILABLE, seenBy1.status());

            // Immediate status update < 1s
            status2.set(PresenceStatus.DO_NOT_DISTURB);
            node2.triggerImmediateBeacon();

            long statusDeadline = System.currentTimeMillis() + 1_500;
            while (System.currentTimeMillis() < statusDeadline) {
                PeerInfo refreshed = node1.getNeighborTable().getPeer(id2.nodeUuid());
                if (refreshed != null && refreshed.status() == PresenceStatus.DO_NOT_DISTURB) {
                    break;
                }
                Thread.sleep(30);
            }
            assertEquals(PresenceStatus.DO_NOT_DISTURB,
                    node1.getNeighborTable().getPeer(id2.nodeUuid()).status());

            // Graceful close triggers BYE -> immediate removal on Node 1
            node2.close();
            long byeDeadline = System.currentTimeMillis() + 1_500;
            while (System.currentTimeMillis() < byeDeadline
                    && node1.getNeighborTable().getPeer(id2.nodeUuid()) != null) {
                Thread.sleep(30);
            }
            assertNull(node1.getNeighborTable().getPeer(id2.nodeUuid()),
                    "Node 2 should disappear immediately after sending BYE");
        }
    }

    @Test
    void broadcastFallbackWorksBetweenTwoNodesOnSameHost() throws Exception {
        NetworkInterfaceOption nif = NetworkUtils.selectDefaultInterface();
        InetAddress group = InetAddress.getByName(ProtocolConstants.MULTICAST_GROUP);
        int testDiscoveryPort = 18889;

        NodeIdentity id1 = NodeIdentity.generate("Broadcast-1", "macOS");
        NodeIdentity id2 = NodeIdentity.generate("Broadcast-2", "macOS");

        try (DiscoveryService node1 = new DiscoveryService(
                     id1, 5301, 5302, group, testDiscoveryPort, nif,
                     DiscoveryMode.BROADCAST_FALLBACK, () -> PresenceStatus.AVAILABLE, new IdentityVerifier(), null);
             DiscoveryService node2 = new DiscoveryService(
                     id2, 5401, 5402, group, testDiscoveryPort, nif,
                     DiscoveryMode.BROADCAST_FALLBACK, () -> PresenceStatus.BUSY, new IdentityVerifier(), null)) {

            node1.start();
            node2.start();

            long deadline = System.currentTimeMillis() + 5_000;
            while (System.currentTimeMillis() < deadline) {
                if (node1.getNeighborTable().getPeer(id2.nodeUuid()) != null
                        && node2.getNeighborTable().getPeer(id1.nodeUuid()) != null) {
                    break;
                }
                Thread.sleep(50);
            }

            assertTrue(node1.getNeighborTable().getPeer(id2.nodeUuid()) != null
                    || node2.getNeighborTable().getPeer(id1.nodeUuid()) != null,
                    "At least one direction of UDP Broadcast fallback should succeed on local interface");
        }
    }

    @Test
    void hybridModeSendsDistinctNoncesWithoutTriggeringReplayWarnings() throws Exception {
        NetworkInterfaceOption nif = NetworkUtils.selectDefaultInterface();
        InetAddress group = InetAddress.getByName(ProtocolConstants.MULTICAST_GROUP);
        int testDiscoveryPort = 18890;

        NodeIdentity id1 = NodeIdentity.generate("Hybrid-1", "macOS");
        NodeIdentity id2 = NodeIdentity.generate("Hybrid-2", "macOS");
        List<NetworkEvent> events1 = new CopyOnWriteArrayList<>();
        List<NetworkEvent> events2 = new CopyOnWriteArrayList<>();

        try (DiscoveryService node1 = new DiscoveryService(
                     id1, 5501, 5502, group, testDiscoveryPort, nif,
                     DiscoveryMode.HYBRID, () -> PresenceStatus.AVAILABLE, new IdentityVerifier(), events1::add);
             DiscoveryService node2 = new DiscoveryService(
                     id2, 5601, 5602, group, testDiscoveryPort, nif,
                     DiscoveryMode.HYBRID, () -> PresenceStatus.AVAILABLE, new IdentityVerifier(), events2::add)) {

            node1.start();
            node2.start();

            long deadline = System.currentTimeMillis() + 4_000;
            while (System.currentTimeMillis() < deadline) {
                if (node1.getNeighborTable().getPeer(id2.nodeUuid()) != null
                        && node2.getNeighborTable().getPeer(id1.nodeUuid()) != null) {
                    break;
                }
                Thread.sleep(50);
            }

            assertNotNull(node1.getNeighborTable().getPeer(id2.nodeUuid()));
            assertNotNull(node2.getNeighborTable().getPeer(id1.nodeUuid()));

            node2.close();
            Thread.sleep(200);

            assertFalse(events1.stream().anyMatch(e -> e.type() == NetworkEventType.SECURITY_WARNING),
                    "HYBRID mode must sign multicast and broadcast datagrams with distinct nonces");
            assertFalse(events2.stream().anyMatch(e -> e.type() == NetworkEventType.SECURITY_WARNING),
                    "HYBRID mode must sign multicast and broadcast datagrams with distinct nonces");
        }
    }
}
