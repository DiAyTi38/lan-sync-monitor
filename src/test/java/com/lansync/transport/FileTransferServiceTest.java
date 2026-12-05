package com.lansync.transport;

import com.lansync.monitor.PresenceManager;
import com.lansync.protocol.ByteCodec;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.TcpFrameType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileTransferServiceTest {

    @Test
    void streamsMultiMegabyteFileWithSha256WithoutBlockingConcurrentClipboard(@TempDir Path tempDir)
            throws Exception {
        Path sendDir = Files.createDirectory(tempDir.resolve("send"));
        Path saveDir = Files.createDirectory(tempDir.resolve("save"));

        // 5.5 MiB random payload -> spans ~88 chunks of 64 KB
        byte[] content = new byte[5 * 1024 * 1024 + 512 * 1024];
        new Random(12345L).nextBytes(content);
        Path sourceFile = sendDir.resolve("large-dataset.bin");
        Files.write(sourceFile, content);
        String expectedSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));

        NodeIdentity senderId = NodeIdentity.generate("Sender", "macOS");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "Linux");
        List<NetworkEvent> receiverEvents = new CopyOnWriteArrayList<>();

        PacketRouter receiverRouter = new PacketRouter();
        PresenceManager receiverPresence = new PresenceManager(receiverEvents::add);
        List<String> concurrentClipboards = new CopyOnWriteArrayList<>();

        receiverRouter.register(TcpFrameType.CLIPBOARD_SYNC, (conn, frame) -> {
            try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(frame.payload()))) {
                concurrentClipboards.add(ByteCodec.readString(dis));
            }
        });

        try (TcpServer receiverServer = new TcpServer(receiverRouter, receiverEvents::add);
             FileTransferService receiverService = new FileTransferService(
                     receiverId, receiverServer::getLocalPort, () -> 5002, List::of,
                     receiverPresence, new IdentityVerifier(), saveDir, receiverEvents::add);
             FileTransferService senderService = new FileTransferService(
                     senderId, () -> 5101, () -> 5102, List::of,
                     new PresenceManager(null), new IdentityVerifier(), sendDir, null)) {

            receiverService.registerOn(receiverRouter);
            receiverService.setApprovalHandler(req -> true);
            int receiverTcpPort = receiverServer.start(0);

            PeerInfo receiverPeer = new PeerInfo(
                    receiverId.nodeUuid(), "Receiver", "Linux",
                    java.net.InetAddress.getLoopbackAddress(), receiverTcpPort, 5002,
                    PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, receiverId.publicKeyBase64()
            );

            var sendFuture = senderService.sendFileAsync(receiverPeer, sourceFile);

            // Concurrently send Clipboard frames over separate TCP connections while file is streaming
            for (int i = 0; i < 3; i++) {
                final int idx = i;
                try (TcpConnection clipConn = TcpConnection.connect(
                        java.net.InetAddress.getLoopbackAddress(), receiverTcpPort)) {
                    clipConn.writeFrame(TcpFrameType.CLIPBOARD_SYNC, ByteCodec.buildPayload(out ->
                            ByteCodec.writeString(out, "clipboard-concurrent-" + idx)));
                }
            }

            FileTransferSnapshot result = sendFuture.get(20, TimeUnit.SECONDS);
            assertEquals(FileTransferSnapshot.TransferState.COMPLETED, result.state());
            assertEquals(expectedSha, result.sha256Hex());
            assertEquals(content.length, result.bytesTransferred());

            Path receivedFile = saveDir.resolve("large-dataset.bin");
            assertTrue(Files.exists(receivedFile));
            assertArrayEquals(content, Files.readAllBytes(receivedFile));
            assertEquals(3, concurrentClipboards.size());

            // Verify zero leftover .part files
            try (var stream = Files.list(saveDir)) {
                assertEquals(1, stream.count());
            }
            assertTrue(receiverEvents.stream().anyMatch(e -> e.type() == NetworkEventType.FILE_HASH_OK));
        }
    }

    @Test
    void transfersZeroByteFileCleanly(@TempDir Path tempDir) throws Exception {
        Path sendDir = Files.createDirectory(tempDir.resolve("send"));
        Path saveDir = Files.createDirectory(tempDir.resolve("save"));
        Path emptyFile = sendDir.resolve("empty.txt");
        Files.createFile(emptyFile);

        NodeIdentity senderId = NodeIdentity.generate("Sender", "macOS");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "macOS");
        PacketRouter router = new PacketRouter();

        try (TcpServer server = new TcpServer(router, null);
             FileTransferService receiver = new FileTransferService(
                     receiverId, server::getLocalPort, () -> 5002, List::of,
                     new PresenceManager(null), new IdentityVerifier(), saveDir, null);
             FileTransferService sender = new FileTransferService(
                     senderId, () -> 5101, () -> 5102, List::of,
                     new PresenceManager(null), new IdentityVerifier(), sendDir, null)) {

            receiver.registerOn(router);
            receiver.setApprovalHandler(req -> true);
            int port = server.start(0);

            PeerInfo target = new PeerInfo(
                    receiverId.nodeUuid(), "Receiver", "macOS",
                    java.net.InetAddress.getLoopbackAddress(), port, 5002,
                    PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, receiverId.publicKeyBase64()
            );

            FileTransferSnapshot snap = sender.sendFileAsync(target, emptyFile).get(10, TimeUnit.SECONDS);
            assertEquals(FileTransferSnapshot.TransferState.COMPLETED, snap.state());
            assertEquals(100.0, snap.progressPercent(), 0.01);
            assertTrue(Files.exists(saveDir.resolve("empty.txt")));
            assertEquals(0L, Files.size(saveDir.resolve("empty.txt")));
        }
    }

    @Test
    void rejectsWhenUserDeclinesOrPeerIsInDoNotDisturb(@TempDir Path tempDir) throws Exception {
        Path sendDir = Files.createDirectory(tempDir.resolve("send"));
        Path saveDir = Files.createDirectory(tempDir.resolve("save"));
        Path file = sendDir.resolve("note.txt");
        Files.writeString(file, "hello");

        NodeIdentity senderId = NodeIdentity.generate("Sender", "macOS");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "macOS");
        PacketRouter router = new PacketRouter();
        PresenceManager receiverPresence = new PresenceManager(null);
        AtomicInteger promptCount = new AtomicInteger(0);

        try (TcpServer server = new TcpServer(router, null);
             FileTransferService receiver = new FileTransferService(
                     receiverId, server::getLocalPort, () -> 5002, List::of,
                     receiverPresence, new IdentityVerifier(), saveDir, null);
             FileTransferService sender = new FileTransferService(
                     senderId, () -> 5101, () -> 5102, List::of,
                     new PresenceManager(null), new IdentityVerifier(), sendDir, null)) {

            receiver.registerOn(router);
            receiver.setApprovalHandler(req -> {
                promptCount.incrementAndGet();
                return false;
            });
            int port = server.start(0);

            PeerInfo target = new PeerInfo(
                    receiverId.nodeUuid(), "Receiver", "macOS",
                    java.net.InetAddress.getLoopbackAddress(), port, 5002,
                    PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, receiverId.publicKeyBase64()
            );

            // 1. User rejects
            FileTransferSnapshot rejected = sender.sendFileAsync(target, file).get(10, TimeUnit.SECONDS);
            assertEquals(FileTransferSnapshot.TransferState.REJECTED, rejected.state());
            assertEquals(1, promptCount.get());

            // 2. DND auto-rejects WITHOUT invoking approvalHandler
            receiverPresence.setStatus(PresenceStatus.DO_NOT_DISTURB);
            FileTransferSnapshot dndRejected = sender.sendFileAsync(target, file).get(10, TimeUnit.SECONDS);
            assertEquals(FileTransferSnapshot.TransferState.REJECTED, dndRejected.state());
            assertTrue(dndRejected.statusMessage().contains("Do Not Disturb"));
            assertEquals(1, promptCount.get(), "DND must auto-reject without interrupting user");
            try (var stream = Files.list(saveDir)) {
                assertEquals(0, stream.count());
            }
        }
    }

    @Test
    void cancelsMidTransferAndDeletesPartFileCompletely(@TempDir Path tempDir) throws Exception {
        Path sendDir = Files.createDirectory(tempDir.resolve("send"));
        Path saveDir = Files.createDirectory(tempDir.resolve("save"));

        byte[] content = new byte[20 * 1024 * 1024]; // 20 MiB
        new Random(77L).nextBytes(content);
        Path sourceFile = sendDir.resolve("cancel-me.bin");
        Files.write(sourceFile, content);

        NodeIdentity senderId = NodeIdentity.generate("Sender", "macOS");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "macOS");
        PacketRouter router = new PacketRouter();
        List<NetworkEvent> events = new CopyOnWriteArrayList<>();
        CountDownLatch receiverCancelledLatch = new CountDownLatch(1);

        try (TcpServer server = new TcpServer(router, events::add);
             FileTransferService receiver = new FileTransferService(
                     receiverId, server::getLocalPort, () -> 5002, List::of,
                     new PresenceManager(null), new IdentityVerifier(), saveDir, events::add);
             FileTransferService sender = new FileTransferService(
                     senderId, () -> 5101, () -> 5102, List::of,
                     new PresenceManager(null), new IdentityVerifier(), sendDir, events::add)) {

            receiver.registerOn(router);
            receiver.setApprovalHandler(req -> true);
            receiver.addListener(snap -> {
                if (snap.state() == FileTransferSnapshot.TransferState.TRANSFERRING
                        && snap.bytesTransferred() > 0) {
                    receiver.cancelTransfer(snap.transferId(), "Test mid-transfer abort");
                }
                if (snap.state() == FileTransferSnapshot.TransferState.CANCELLED) {
                    receiverCancelledLatch.countDown();
                }
            });

            int port = server.start(0);
            PeerInfo target = new PeerInfo(
                    receiverId.nodeUuid(), "Receiver", "macOS",
                    java.net.InetAddress.getLoopbackAddress(), port, 5002,
                    PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, receiverId.publicKeyBase64()
            );

            FileTransferSnapshot result = sender.sendFileAsync(target, sourceFile).get(10, TimeUnit.SECONDS);
            assertEquals(FileTransferSnapshot.TransferState.CANCELLED, result.state());
            assertTrue(receiverCancelledLatch.await(5, TimeUnit.SECONDS));

            long deadline = System.currentTimeMillis() + 2_000;
            while (System.currentTimeMillis() < deadline) {
                try (var s = Files.list(saveDir)) {
                    if (s.count() == 0) {
                        break;
                    }
                }
                Thread.sleep(20);
            }
            try (var s = Files.list(saveDir)) {
                assertEquals(0, s.count(), "All .part temporary files must be deleted after cancel");
            }
        }
    }

    @Test
    void rejectsCorruptSha256AndDeletesPartFile(@TempDir Path tempDir) throws Exception {
        Path saveDir = Files.createDirectory(tempDir.resolve("save"));
        NodeIdentity senderId = NodeIdentity.generate("Sender", "macOS");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "macOS");
        PacketRouter router = new PacketRouter();
        List<NetworkEvent> events = new CopyOnWriteArrayList<>();

        try (TcpServer server = new TcpServer(router, events::add);
             FileTransferService receiver = new FileTransferService(
                     receiverId, server::getLocalPort, () -> 5002, List::of,
                     new PresenceManager(null), new IdentityVerifier(), saveDir, events::add)) {

            receiver.registerOn(router);
            receiver.setApprovalHandler(req -> true);
            int port = server.start(0);

            String badTransferId = UUID.randomUUID().toString();
            try (TcpConnection conn = TcpConnection.connect(java.net.InetAddress.getLoopbackAddress(), port)) {
                byte[] badReq = FileTransferCodec.encodeFileReq(
                        senderId, 5101, 5102, badTransferId, "../hacked/tampered.bin", 10L
                );
                conn.writeFrame(TcpFrameType.FILE_REQ, badReq);
                var respFrame = conn.readFrame();
                assertEquals(TcpFrameType.FILE_RESPONSE, respFrame.type());
                assertTrue(FileTransferCodec.decodeFileResponse(respFrame.payload()).accepted());

                conn.writeFrame(TcpFrameType.FILE_CHUNK,
                        FileTransferCodec.encodeFileChunk(badTransferId, 0, new byte[10], 10));
                conn.writeFrame(TcpFrameType.FILE_END,
                        FileTransferCodec.encodeFileEnd(badTransferId, "0".repeat(64), 10L));

                var finalFrame = conn.readFrame();
                assertEquals(TcpFrameType.FILE_RESPONSE, finalFrame.type());
                var finalResp = FileTransferCodec.decodeFileResponse(finalFrame.payload());
                assertFalse(finalResp.accepted());
                assertTrue(finalResp.reason().contains("SHA-256"));
            }

            assertTrue(events.stream().anyMatch(e -> e.type() == NetworkEventType.FILE_HASH_FAIL));
            try (var s = Files.list(saveDir)) {
                assertEquals(0, s.count(), "Corrupted transfer .part must be deleted");
            }
        }
    }

    @Test
    void rejectsBeforePromptWhenDiskSpaceIsInsufficient(@TempDir Path tempDir) throws Exception {
        Path saveDir = Files.createDirectory(tempDir.resolve("save"));
        NodeIdentity senderId = NodeIdentity.generate("Sender", "macOS");
        NodeIdentity receiverId = NodeIdentity.generate("Receiver", "macOS");
        PacketRouter router = new PacketRouter();
        AtomicInteger promptCalls = new AtomicInteger(0);

        try (TcpServer server = new TcpServer(router, null);
             FileTransferService receiver = new FileTransferService(
                     receiverId, server::getLocalPort, () -> 5002, List::of,
                     new PresenceManager(null), new IdentityVerifier(), saveDir, null)) {

            receiver.registerOn(router);
            receiver.setApprovalHandler(req -> {
                promptCalls.incrementAndGet();
                return true;
            });
            int port = server.start(0);

            String transferId = UUID.randomUUID().toString();
            try (TcpConnection conn = TcpConnection.connect(java.net.InetAddress.getLoopbackAddress(), port)) {
                byte[] reqPayload = FileTransferCodec.encodeFileReq(
                        senderId, 5101, 5002, transferId, "too-big.iso", Long.MAX_VALUE
                );
                conn.writeFrame(TcpFrameType.FILE_REQ, reqPayload);
                var respFrame = conn.readFrame();
                assertEquals(TcpFrameType.FILE_RESPONSE, respFrame.type());
                var resp = FileTransferCodec.decodeFileResponse(respFrame.payload());
                assertFalse(resp.accepted());
                assertTrue(resp.reason().contains("Insufficient disk space"));
            }
            assertEquals(0, promptCalls.get(), "Must reject insufficient disk space before prompting user");
        }
    }
}
