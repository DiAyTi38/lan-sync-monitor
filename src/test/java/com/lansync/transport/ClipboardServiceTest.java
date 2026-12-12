package com.lansync.transport;

import com.lansync.discovery.NeighborTable;
import com.lansync.monitor.PresenceManager;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClipboardServiceTest {

    private static final class InMemoryClipboardAccessor implements ClipboardAccessor {
        private final AtomicReference<String> value = new AtomicReference<>();

        @Override
        public Optional<String> readText() {
            String v = value.get();
            return (v == null || v.isEmpty()) ? Optional.empty() : Optional.of(v);
        }

        @Override
        public void writeText(String text) {
            value.set(text);
        }
    }

    @Test
    void syncsLargeUtf8Beyond64KAndEnforcesAntiEchoToggleDndAndSizeLimit() throws Exception {
        NodeIdentity senderId = NodeIdentity.generate("Sender", "macOS");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "Linux");

        PacketRouter receiverRouter = new PacketRouter();
        PresenceManager receiverPresence = new PresenceManager(null);
        List<NetworkEvent> receiverEvents = new CopyOnWriteArrayList<>();
        InMemoryClipboardAccessor senderClipboard = new InMemoryClipboardAccessor();
        InMemoryClipboardAccessor receiverClipboard = new InMemoryClipboardAccessor();

        try (NeighborTable receiverTable = new NeighborTable(receiverId.nodeUuid(), receiverEvents::add);
             TcpServer receiverServer = new TcpServer(receiverRouter, receiverEvents::add)) {

            int receiverTcpPort = receiverServer.start(0);

            ClipboardService receiverClip = new ClipboardService(
                    receiverId, receiverServer::getLocalPort, () -> 5202,
                    receiverTable::getSnapshot, receiverPresence, new IdentityVerifier(),
                    receiverClipboard, receiverEvents::add
            );
            receiverClip.setPeerLearnedCallback(receiverTable::learnPeerFromSignedTcp);
            receiverClip.registerOn(receiverRouter);

            ClipboardService senderClip = new ClipboardService(
                    senderId, () -> 5101, () -> 5102,
                    List::of, new PresenceManager(null), new IdentityVerifier(),
                    senderClipboard, null
            );

            PeerInfo receiverPeer = new PeerInfo(
                    receiverId.nodeUuid(), "Receiver", "Linux",
                    InetAddress.getLoopbackAddress(), receiverTcpPort, 5202,
                    PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, receiverId.publicKeyBase64()
            );

            // 1. Send > 120 KB UTF-8 text (Vietnamese + emoji)
            String largeText = "Đồng bộ Clipboard LAN 🚀 ".repeat(4_500);
            senderClipboard.writeText(largeText);
            var sent = senderClip.syncLocalClipboardTo(receiverPeer);
            assertTrue(sent.utf8Bytes() > 100_000);

            long deadline = System.currentTimeMillis() + 2_000;
            while (System.currentTimeMillis() < deadline && !largeText.equals(receiverClipboard.readText().orElse(""))) {
                Thread.sleep(20);
            }
            assertEquals(largeText, receiverClipboard.readText().orElse(""));

            // Reverse reachability learned sender's TCP/UDP ports in NeighborTable
            PeerInfo learnedSender = receiverTable.getPeer(senderId.nodeUuid());
            assertNotNull(learnedSender);
            assertEquals(5101, learnedSender.tcpPort());
            assertEquals(5102, learnedSender.udpPort());

            // 2. Anti-echo: sending identical text again must be ignored without overwriting
            int prevIgnored = countIgnored(receiverEvents);
            senderClip.sendTextTo(receiverPeer, largeText);
            waitForIgnoredCount(receiverEvents, prevIgnored + 1);

            // 3. Auto-overwrite OFF keeps old clipboard intact
            receiverClip.setAutoOverwriteEnabled(false);
            prevIgnored = countIgnored(receiverEvents);
            senderClip.sendTextTo(receiverPeer, "new-text-when-auto-off");
            waitForIgnoredCount(receiverEvents, prevIgnored + 1);
            assertEquals(largeText, receiverClipboard.readText().orElse(""));

            // 4. DO_NOT_DISTURB blocks auto-overwrite even if toggle is ON
            receiverClip.setAutoOverwriteEnabled(true);
            receiverPresence.setStatus(PresenceStatus.DO_NOT_DISTURB);
            prevIgnored = countIgnored(receiverEvents);
            senderClip.sendTextTo(receiverPeer, "blocked-by-dnd");
            waitForIgnoredCount(receiverEvents, prevIgnored + 1);
            assertEquals(largeText, receiverClipboard.readText().orElse(""));

            // 5. Payload exceeding MAX_FRAME_SIZE (1 MiB) is rejected locally (both raw oversized and metadata-pushed)
            String oversized = "X".repeat(1_100_000);
            assertThrows(ClipboardAccessException.class, () -> senderClip.sendTextTo(receiverPeer, oversized));
            String boundaryOversized = "X".repeat(1_048_550);
            assertThrows(ClipboardAccessException.class, () -> senderClip.sendTextTo(receiverPeer, boundaryOversized));
        }
    }

    @Test
    void blocksAutoOverwriteOnUnknownPeerImpersonationAndFloodRateLimit() throws Exception {
        NodeIdentity legitPeerId = NodeIdentity.generate("Alice-PC", "macOS");
        NodeIdentity imposterId = NodeIdentity.generate("Alice-PC", "Windows 11");
        NodeIdentity strangerId = NodeIdentity.generate("Unknown-Node", "Linux");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "macOS");

        PacketRouter receiverRouter = new PacketRouter();
        PresenceManager receiverPresence = new PresenceManager(null);
        List<NetworkEvent> receiverEvents = new CopyOnWriteArrayList<>();
        InMemoryClipboardAccessor receiverClipboard = new InMemoryClipboardAccessor();
        receiverClipboard.writeText("original-safe-clipboard");

        PeerInfo legitKnownPeer = new PeerInfo(
                legitPeerId.nodeUuid(), "Alice-PC", "macOS",
                InetAddress.getLoopbackAddress(), 5111, 5112,
                PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, legitPeerId.publicKeyBase64()
        );

        try (TcpServer receiverServer = new TcpServer(receiverRouter, receiverEvents::add)) {
            int port = receiverServer.start(0);
            ClipboardService receiverClip = new ClipboardService(
                    receiverId, receiverServer::getLocalPort, () -> 5202,
                    () -> List.of(legitKnownPeer), receiverPresence, new IdentityVerifier(),
                    receiverClipboard, receiverEvents::add
            );
            receiverClip.setRequireKnownPeerForAutoOverwrite(true);
            receiverClip.setInboundRateLimit(2, 30_000L);
            receiverClip.registerOn(receiverRouter);

            PeerInfo receiverPeer = new PeerInfo(
                    receiverId.nodeUuid(), "Receiver", "macOS",
                    InetAddress.getLoopbackAddress(), port, 5202,
                    PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, receiverId.publicKeyBase64()
            );

            // 1. Unknown NEW_PEER is blocked from overwriting OS clipboard when Known Peers Only is ON
            ClipboardService strangerClip = new ClipboardService(
                    strangerId, () -> 5301, () -> 5302,
                    List::of, new PresenceManager(null), new IdentityVerifier(),
                    new InMemoryClipboardAccessor(), null
            );
            int prevIgnored = countIgnored(receiverEvents);
            strangerClip.sendTextTo(receiverPeer, "stranger-injection");
            waitForIgnoredCount(receiverEvents, prevIgnored + 1);
            assertEquals("original-safe-clipboard", receiverClipboard.readText().orElse(""));

            // 2. Display-name impersonator is ALWAYS blocked from overwriting OS clipboard even if known-only is OFF
            receiverClip.setRequireKnownPeerForAutoOverwrite(false);
            ClipboardService imposterClip = new ClipboardService(
                    imposterId, () -> 5401, () -> 5402,
                    List::of, new PresenceManager(null), new IdentityVerifier(),
                    new InMemoryClipboardAccessor(), null
            );
            prevIgnored = countIgnored(receiverEvents);
            imposterClip.sendTextTo(receiverPeer, "imposter-command");
            waitForIgnoredCount(receiverEvents, prevIgnored + 1);
            assertEquals("original-safe-clipboard", receiverClipboard.readText().orElse(""));
            assertTrue(receiverEvents.stream().anyMatch(e -> e.type() == NetworkEventType.SECURITY_WARNING));

            // 3. Sliding-window rate limit blocks 3rd rapid update from the same sender
            ClipboardService legitClip = new ClipboardService(
                    legitPeerId, () -> 5111, () -> 5112,
                    List::of, new PresenceManager(null), new IdentityVerifier(),
                    new InMemoryClipboardAccessor(), null
            );
            legitClip.sendTextTo(receiverPeer, "msg-1");
            legitClip.sendTextTo(receiverPeer, "msg-2");
            long deadline = System.currentTimeMillis() + 2_000;
            while (System.currentTimeMillis() < deadline && !"msg-2".equals(receiverClipboard.readText().orElse(""))) {
                Thread.sleep(20);
            }
            assertEquals("msg-2", receiverClipboard.readText().orElse(""));

            prevIgnored = countIgnored(receiverEvents);
            legitClip.sendTextTo(receiverPeer, "msg-3-flood");
            waitForIgnoredCount(receiverEvents, prevIgnored + 1);
            assertEquals("msg-2", receiverClipboard.readText().orElse(""));
            assertTrue(receiverEvents.stream().anyMatch(e -> e.type() == NetworkEventType.SECURITY_WARNING
                    && e.message().contains("Rate limit exceeded")));
        }
    }

    private static int countIgnored(List<NetworkEvent> events) {
        return (int) events.stream().filter(e -> e.type() == NetworkEventType.CLIPBOARD_IGNORED).count();
    }

    private static void waitForIgnoredCount(List<NetworkEvent> events, int target) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 2_000;
        while (System.currentTimeMillis() < deadline && countIgnored(events) < target) {
            Thread.sleep(20);
        }
        assertTrue(countIgnored(events) >= target);
    }
}
