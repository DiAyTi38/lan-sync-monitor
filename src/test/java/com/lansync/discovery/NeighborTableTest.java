package com.lansync.discovery;

import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PeerTableListener;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.ProtocolConstants;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class NeighborTableTest {

    @Test
    void evictsPeerAtExactSixSecondMonotonicTtlAndRefreshesOnHeartbeat() throws Exception {
        AtomicLong clockNano = new AtomicLong(1_000_000_000L);
        List<NetworkEvent> events = new CopyOnWriteArrayList<>();
        List<String> removedReasons = new CopyOnWriteArrayList<>();

        NodeIdentity local = NodeIdentity.generate("Local", "macOS");
        NodeIdentity remote = NodeIdentity.generate("Remote", "Linux");
        InetAddress remoteIp = InetAddress.getByName("192.168.1.50");

        try (NeighborTable table = new NeighborTable(
                local.nodeUuid(),
                ProtocolConstants.NEIGHBOR_TTL_NANOS,
                clockNano::get,
                events::add,
                false
        )) {
            table.addListener(new PeerTableListener() {
                @Override
                public void onPeerAdded(PeerInfo peer) {
                }

                @Override
                public void onPeerUpdated(PeerInfo peer) {
                }

                @Override
                public void onPeerRemoved(PeerInfo peer, String reason) {
                    removedReasons.add(reason);
                }
            });

            var beacon = new UdpDiscoveryCodec.BeaconPacket(
                    remote.nodeUuid(), "Remote", "Linux", PresenceStatus.AVAILABLE,
                    5001, 5002, System.currentTimeMillis(), 1L, remote.publicKeyEncoded()
            );

            table.upsertBeacon(beacon, remoteIp);
            assertEquals(1, table.size());

            // Refresh at t = 4s -> keeps peer alive at t = 8s
            clockNano.addAndGet(4_000_000_000L);
            table.upsertBeacon(beacon, remoteIp);
            table.updateLatency(remote.nodeUuid(), 1.45, 0.0);

            clockNano.addAndGet(4_000_000_000L); // 4s since last heartbeat
            assertEquals(0, table.evictExpired());
            assertEquals(1, table.size());
            assertEquals(1.45, table.getPeer(remote.nodeUuid()).rttMs(), 0.001);

            // Advance 2 more seconds -> total 6s since last heartbeat -> must evict!
            clockNano.addAndGet(2_000_000_000L);
            assertEquals(1, table.evictExpired());
            assertEquals(0, table.size());
            assertEquals(1, removedReasons.size());
            assertEquals(1, events.stream().filter(e -> e.type() == NetworkEventType.PEER_TIMEOUT).count());
        }
    }

    @Test
    void byeRemovesImmediatelyAndManualPeerPersistsUntilPromoted() throws Exception {
        AtomicLong clockNano = new AtomicLong(1_000_000_000L);
        List<NetworkEvent> events = new CopyOnWriteArrayList<>();

        NodeIdentity local = NodeIdentity.generate("Local", "macOS");
        NodeIdentity peer = NodeIdentity.generate("Peer-A", "Windows");
        InetAddress peerIp = InetAddress.getByName("192.168.1.77");

        try (NeighborTable table = new NeighborTable(
                local.nodeUuid(),
                ProtocolConstants.NEIGHBOR_TTL_NANOS,
                clockNano::get,
                events::add,
                false
        )) {
            PeerInfo manual = table.addManualPeer(peerIp, 6001, "Manual-Node");
            assertNotNull(manual);
            assertEquals(1, table.size());

            // Manual peer survives well beyond 6s TTL
            clockNano.addAndGet(20_000_000_000L);
            assertEquals(0, table.evictExpired());
            assertEquals(1, table.size());

            // Real BEACON from same (IP, tcpPort) promotes manual entry cleanly without duplicates
            var beacon = new UdpDiscoveryCodec.BeaconPacket(
                    peer.nodeUuid(), "Peer-A", "Windows", PresenceStatus.DO_NOT_DISTURB,
                    6001, 6002, System.currentTimeMillis(), 2L, peer.publicKeyEncoded()
            );
            table.upsertBeacon(beacon, peerIp);
            assertEquals(1, table.size());
            assertNull(table.getPeer(manual.nodeUuid()));
            assertNotNull(table.getPeer(peer.nodeUuid()));

            // BYE removes immediately
            table.removeByBye(peer.nodeUuid());
            assertEquals(0, table.size());
            assertEquals(1, events.stream().filter(e -> e.type() == NetworkEventType.PEER_BYE).count());
        }
    }
}
