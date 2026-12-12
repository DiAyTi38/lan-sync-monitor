package com.lansync.transport;

import com.lansync.protocol.ByteCodec;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.PacketFrame;
import com.lansync.protocol.TcpFrameType;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TcpServerRouterTest {

    @Test
    void routesConcurrentClipboardAndStatefulFileSessionWithoutBlockingAccept() throws Exception {
        List<NetworkEvent> events = new CopyOnWriteArrayList<>();
        PacketRouter router = new PacketRouter();

        List<String> receivedClipboards = new CopyOnWriteArrayList<>();
        CountDownLatch slowSessionStarted = new CountDownLatch(1);
        CountDownLatch releaseSlowSession = new CountDownLatch(1);
        CountDownLatch clipboardsDone = new CountDownLatch(5);

        router.register(TcpFrameType.CLIPBOARD_SYNC, (conn, firstFrame) -> {
            try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(firstFrame.payload()))) {
                receivedClipboards.add(ByteCodec.readString(dis));
            }
            clipboardsDone.countDown();
        });

        router.register(TcpFrameType.FILE_REQ, (conn, firstFrame) -> {
            slowSessionStarted.countDown();
            try {
                releaseSlowSession.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            conn.writeFrame(TcpFrameType.FILE_RESPONSE, ByteCodec.buildPayload(out -> {
                out.writeBoolean(true);
                ByteCodec.writeString(out, "OK");
            }));
        });

        try (TcpServer server = new TcpServer(router, events::add)) {
            int port = server.start(0, InetAddress.getLoopbackAddress());
            assertTrue(port > 0);
            assertTrue(server.isRunning());

            ExecutorService clients = Executors.newFixedThreadPool(6);
            // Launch 1 slow stateful FILE_REQ session
            var fileFuture = clients.submit(() -> {
                try (TcpConnection conn = TcpConnection.connect(InetAddress.getLoopbackAddress(), port)) {
                    conn.writeFrame(TcpFrameType.FILE_REQ, ByteCodec.buildPayload(out ->
                            ByteCodec.writeString(out, "demo.bin")));
                    PacketFrame response = conn.readFrame();
                    assertEquals(TcpFrameType.FILE_RESPONSE, response.type());
                    try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(response.payload()))) {
                        assertTrue(dis.readBoolean());
                        assertEquals("OK", ByteCodec.readString(dis));
                    }
                }
                return null;
            });

            assertTrue(slowSessionStarted.await(3, TimeUnit.SECONDS));

            // While FILE_REQ session is waiting, 5 concurrent CLIPBOARD_SYNC connections must still succeed.
            for (int i = 0; i < 5; i++) {
                final int idx = i;
                clients.submit(() -> {
                    try (TcpConnection conn = TcpConnection.connect(InetAddress.getLoopbackAddress(), port)) {
                        conn.writeFrame(TcpFrameType.CLIPBOARD_SYNC, ByteCodec.buildPayload(out ->
                                ByteCodec.writeString(out, "clip-" + idx)));
                    }
                    return null;
                });
            }

            assertTrue(clipboardsDone.await(5, TimeUnit.SECONDS));
            assertEquals(5, receivedClipboards.size());

            releaseSlowSession.countDown();
            fileFuture.get(5, TimeUnit.SECONDS);

            // Unregistered frame type should emit ERROR event without crashing server.
            try (TcpConnection conn = TcpConnection.connect(InetAddress.getLoopbackAddress(), port)) {
                conn.writeFrame(TcpFrameType.FILE_CANCEL, new byte[0]);
            }

            // Give server worker a moment to emit error event.
            long deadline = System.currentTimeMillis() + 2_000;
            while (System.currentTimeMillis() < deadline
                    && events.stream().noneMatch(e -> e.type() == NetworkEventType.ERROR)) {
                Thread.sleep(20);
            }
            assertTrue(events.stream().anyMatch(e -> e.type() == NetworkEventType.ERROR));
            assertTrue(server.isRunning());

            clients.shutdownNow();
        }
    }

    @Test
    void enforcesConcurrentConnectionLimitsAgainstSlowlorisFlood() throws Exception {
        List<NetworkEvent> events = new CopyOnWriteArrayList<>();
        PacketRouter router = new PacketRouter();
        CountDownLatch twoConnected = new CountDownLatch(2);
        CountDownLatch releaseHolders = new CountDownLatch(1);

        router.register(TcpFrameType.FILE_REQ, (conn, firstFrame) -> {
            twoConnected.countDown();
            try {
                releaseHolders.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        try (TcpServer server = new TcpServer(router, events::add)) {
            server.setConnectionLimits(2, 2);
            int port = server.start(0, InetAddress.getLoopbackAddress());

            ExecutorService pool = Executors.newFixedThreadPool(3);
            try {
                var h1 = pool.submit(() -> {
                    try (TcpConnection c = TcpConnection.connect(InetAddress.getLoopbackAddress(), port)) {
                        c.writeFrame(TcpFrameType.FILE_REQ, new byte[0]);
                        releaseHolders.await(5, TimeUnit.SECONDS);
                    }
                    return null;
                });
                var h2 = pool.submit(() -> {
                    try (TcpConnection c = TcpConnection.connect(InetAddress.getLoopbackAddress(), port)) {
                        c.writeFrame(TcpFrameType.FILE_REQ, new byte[0]);
                        releaseHolders.await(5, TimeUnit.SECONDS);
                    }
                    return null;
                });

                assertTrue(twoConnected.await(3, TimeUnit.SECONDS));

                // 3rd simultaneous connection exceeds per-IP/global cap of 2 and must be rejected immediately
                try (TcpConnection rejected = TcpConnection.connect(InetAddress.getLoopbackAddress(), port)) {
                    rejected.setSoTimeout(2_000);
                    // Wait briefly for server acceptLoop to close the excess socket
                    long deadline = System.currentTimeMillis() + 2_000;
                    while (System.currentTimeMillis() < deadline
                            && events.stream().noneMatch(e -> e.type() == NetworkEventType.SECURITY_WARNING)) {
                        Thread.sleep(20);
                    }
                }

                assertTrue(events.stream().anyMatch(e -> e.type() == NetworkEventType.SECURITY_WARNING
                        && e.message().contains("concurrent connection limit exceeded")));

                releaseHolders.countDown();
                h1.get(5, TimeUnit.SECONDS);
                h2.get(5, TimeUnit.SECONDS);
            } finally {
                pool.shutdownNow();
            }
        }
    }
}
