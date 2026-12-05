package com.lansync.monitor;

import com.lansync.discovery.NeighborTable;
import com.lansync.discovery.UdpDiscoveryCodec;
import com.lansync.protocol.LatencyStats;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LatencyMonitorTest {

    @Test
    void measuresRttJitterAndPacketLossAcrossReachableAndUnreachablePeers() throws Exception {
        NodeIdentity local = NodeIdentity.generate("Local", "macOS");
        NodeIdentity remote = NodeIdentity.generate("Remote", "Linux");
        NodeIdentity offline = NodeIdentity.generate("Offline", "Windows");
        List<NetworkEvent> events = new CopyOnWriteArrayList<>();

        try (NeighborTable table = new NeighborTable(local.nodeUuid(), events::add);
             UdpPingServer localServer = new UdpPingServer(local.nodeUuid(), events::add);
             UdpPingServer remoteServer = new UdpPingServer(remote.nodeUuid(), events::add);
             LatencyMonitor monitor = new LatencyMonitor(localServer, table, events::add, 250, 200)) {

            localServer.start(0);
            int remotePort = remoteServer.start(0);

            InetAddress loopback = InetAddress.getLoopbackAddress();
            PeerInfo remotePeer = table.upsertBeacon(
                    new UdpDiscoveryCodec.BeaconPacket(
                            remote.nodeUuid(), "Remote", "Linux", PresenceStatus.AVAILABLE,
                            5001, remotePort, System.currentTimeMillis(), 1L, remote.publicKeyEncoded()
                    ),
                    loopback
            );

            for (int i = 0; i < 4; i++) {
                LatencyMonitor.PingResult res = monitor.pingOnce(remotePeer).get(2, TimeUnit.SECONDS);
                assertTrue(res.success(), "Ping #" + i + " should succeed");
                assertTrue(res.rttMs() > 0 && res.rttMs() < 500.0);
            }

            LatencyStats stats = monitor.getStats(remote.nodeUuid());
            assertEquals(4, stats.sentCount());
            assertEquals(4, stats.receivedCount());
            assertEquals(0.0, stats.packetLossPercent(), 0.001);
            assertTrue(stats.minRttMs() <= stats.avgRttMs());
            assertTrue(stats.jitterMs() >= 0.0);
            assertTrue(table.getPeer(remote.nodeUuid()).rttMs() > 0.0);

            // Now test timeout + recovery against an ephemeral port that is initially closed, then opened
            int closedPort;
            try (UdpPingServer temp = new UdpPingServer(offline.nodeUuid(), null)) {
                closedPort = temp.start(0);
            }
            PeerInfo offlinePeer = table.upsertBeacon(
                    new UdpDiscoveryCodec.BeaconPacket(
                            offline.nodeUuid(), "Offline", "Windows", PresenceStatus.BUSY,
                            5002, closedPort, System.currentTimeMillis(), 2L, offline.publicKeyEncoded()
                    ),
                    loopback
            );

            LatencyMonitor.PingResult timeoutRes = monitor.pingOnce(offlinePeer).get(2, TimeUnit.SECONDS);
            assertFalse(timeoutRes.success());
            assertEquals(-1.0, timeoutRes.rttMs());
            assertEquals(100.0, timeoutRes.stats().packetLossPercent(), 0.001);
            assertTrue(events.stream().anyMatch(e -> e.type() == NetworkEventType.PING_TIMEOUT));

            // Re-open on same port -> next ping should succeed and emit PING_OK recovery
            try (UdpPingServer recoveredServer = new UdpPingServer(offline.nodeUuid(), null)) {
                recoveredServer.start(closedPort);
                LatencyMonitor.PingResult recoveredRes = monitor.pingOnce(offlinePeer).get(2, TimeUnit.SECONDS);
                assertTrue(recoveredRes.success());
                assertEquals(50.0, recoveredRes.stats().packetLossPercent(), 0.001);
                assertTrue(events.stream().anyMatch(e -> e.type() == NetworkEventType.PING_OK));
            }
        }
    }

    @Test
    void continuousMonitoringTracksSelectedPeerAndStopsCleanly() throws Exception {
        NodeIdentity local = NodeIdentity.generate("Local", "macOS");
        NodeIdentity remote = NodeIdentity.generate("Remote", "macOS");
        List<LatencyStats> updates = new CopyOnWriteArrayList<>();

        try (NeighborTable table = new NeighborTable(local.nodeUuid(), null);
             UdpPingServer localServer = new UdpPingServer(local.nodeUuid(), null);
             UdpPingServer remoteServer = new UdpPingServer(remote.nodeUuid(), null);
             LatencyMonitor monitor = new LatencyMonitor(localServer, table, null, 300, 60)) {

            localServer.start(0);
            int remotePort = remoteServer.start(0);

            table.upsertBeacon(
                    new UdpDiscoveryCodec.BeaconPacket(
                            remote.nodeUuid(), "Remote", "macOS", PresenceStatus.AVAILABLE,
                            5001, remotePort, System.currentTimeMillis(), 1L, remote.publicKeyEncoded()
                    ),
                    InetAddress.getLoopbackAddress()
            );

            monitor.addListener(updates::add);
            monitor.startMonitoring(remote.nodeUuid());

            long deadline = System.currentTimeMillis() + 2_000;
            while (System.currentTimeMillis() < deadline && updates.size() < 3) {
                Thread.sleep(20);
            }
            assertTrue(updates.size() >= 3);
            monitor.stopMonitoring();
            assertEquals(null, monitor.getActiveTargetPeerUuid());
        }
    }

    @Test
    void presenceManagerTriggersImmediateBeaconAndEnforcesDndRules() {
        AtomicInteger beaconTriggers = new AtomicInteger(0);
        PresenceManager pm = new PresenceManager(null);
        pm.setImmediateBeaconTrigger(beaconTriggers::incrementAndGet);

        assertEquals(PresenceStatus.AVAILABLE, pm.getStatus());
        assertTrue(pm.shouldAutoOverwriteClipboard());
        assertFalse(pm.shouldAutoRejectFileRequest());

        pm.setStatus(PresenceStatus.BUSY);
        assertEquals(1, beaconTriggers.get());
        assertTrue(pm.shouldAutoOverwriteClipboard());
        assertFalse(pm.shouldAutoRejectFileRequest());

        // Setting same status should not fire redundant beacon
        pm.setStatus(PresenceStatus.BUSY);
        assertEquals(1, beaconTriggers.get());

        pm.setStatus(PresenceStatus.DO_NOT_DISTURB);
        assertEquals(2, beaconTriggers.get());
        assertFalse(pm.shouldAutoOverwriteClipboard());
        assertTrue(pm.shouldAutoRejectFileRequest());
    }
}
