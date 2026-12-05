package com.lansync.protocol;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PacketFramerTest {

    @Test
    void roundtripStickyFramesAndEof() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        PacketFramer writer = new PacketFramer(new ByteArrayInputStream(new byte[0]), wire);

        byte[] p1 = "Xin chào LANP".getBytes(StandardCharsets.UTF_8);
        byte[] p2 = new byte[0];
        byte[] p3 = ("A".repeat(120_000)).getBytes(StandardCharsets.UTF_8); // > 64 KB

        writer.writeFrame(TcpFrameType.CLIPBOARD_SYNC, p1);
        writer.writeFrame(TcpFrameType.FILE_RESPONSE, p2);
        writer.writeFrame(TcpFrameType.FILE_CHUNK, p3);

        PacketFramer reader = new PacketFramer(
                new ByteArrayInputStream(wire.toByteArray()),
                new ByteArrayOutputStream()
        );

        PacketFrame f1 = reader.readFrame();
        assertEquals(TcpFrameType.CLIPBOARD_SYNC, f1.type());
        assertArrayEquals(p1, f1.payload());

        PacketFrame f2 = reader.readFrame();
        assertEquals(TcpFrameType.FILE_RESPONSE, f2.type());
        assertArrayEquals(p2, f2.payload());

        PacketFrame f3 = reader.readFrame();
        assertEquals(TcpFrameType.FILE_CHUNK, f3.type());
        assertArrayEquals(p3, f3.payload());

        assertThrows(EOFException.class, reader::readFrame);
    }

    @Test
    void handlesFragmentedOneByteAtATimeStream() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        PacketFramer writer = new PacketFramer(new ByteArrayInputStream(new byte[0]), wire);
        byte[] expected = "Fragmented-TCP-Stream-Payload-Check-12345".getBytes(StandardCharsets.UTF_8);
        writer.writeFrame(TcpFrameType.FILE_REQ, expected);

        byte[] rawBytes = wire.toByteArray();
        InputStream trickleStream = new InputStream() {
            private int idx = 0;

            @Override
            public int read() {
                return idx < rawBytes.length ? (rawBytes[idx++] & 0xFF) : -1;
            }

            @Override
            public int read(byte[] b, int off, int len) {
                if (idx >= rawBytes.length) {
                    return -1;
                }
                b[off] = rawBytes[idx++];
                return 1;
            }
        };

        PacketFramer reader = new PacketFramer(trickleStream, new ByteArrayOutputStream());
        PacketFrame decoded = reader.readFrame();
        assertEquals(TcpFrameType.FILE_REQ, decoded.type());
        assertArrayEquals(expected, decoded.payload());
    }

    @Test
    void rejectsInvalidMagicHeader() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(wire)) {
            dos.writeInt(0xDEADBEEF);
            dos.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            dos.writeByte(TcpFrameType.CLIPBOARD_SYNC.getCode());
            dos.writeInt(4);
            dos.writeInt(1234);
        }

        PacketFramer reader = new PacketFramer(
                new ByteArrayInputStream(wire.toByteArray()),
                new ByteArrayOutputStream()
        );

        ProtocolException ex = assertThrows(ProtocolException.class, reader::readFrame);
        assertTrue(ex.getMessage().contains("magic"));
    }

    @Test
    void rejectsUnsupportedProtocolVersion() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(wire)) {
            dos.writeInt(ProtocolConstants.MAGIC_HEADER);
            dos.writeByte(0x09); // unsupported version
            dos.writeByte(TcpFrameType.CLIPBOARD_SYNC.getCode());
            dos.writeInt(0);
        }

        PacketFramer reader = new PacketFramer(
                new ByteArrayInputStream(wire.toByteArray()),
                new ByteArrayOutputStream()
        );

        ProtocolException ex = assertThrows(ProtocolException.class, reader::readFrame);
        assertTrue(ex.getMessage().contains("version"));
    }

    @Test
    void rejectsUnknownFrameType() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(wire)) {
            dos.writeInt(ProtocolConstants.MAGIC_HEADER);
            dos.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            dos.writeByte(0x7F);
            dos.writeInt(0);
        }

        PacketFramer reader = new PacketFramer(
                new ByteArrayInputStream(wire.toByteArray()),
                new ByteArrayOutputStream()
        );

        assertThrows(ProtocolException.class, reader::readFrame);
    }

    @Test
    void rejectsNegativeAndOversizedLengthBeforeAllocation() throws IOException {
        // Test Integer.MAX_VALUE length: must fail cleanly without OutOfMemoryError.
        ByteArrayOutputStream oversized = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(oversized)) {
            dos.writeInt(ProtocolConstants.MAGIC_HEADER);
            dos.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            dos.writeByte(TcpFrameType.CLIPBOARD_SYNC.getCode());
            dos.writeInt(Integer.MAX_VALUE);
        }
        PacketFramer reader1 = new PacketFramer(
                new ByteArrayInputStream(oversized.toByteArray()),
                new ByteArrayOutputStream()
        );
        assertThrows(ProtocolException.class, reader1::readFrame);

        // Test negative length
        ByteArrayOutputStream negative = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(negative)) {
            dos.writeInt(ProtocolConstants.MAGIC_HEADER);
            dos.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            dos.writeByte(TcpFrameType.CLIPBOARD_SYNC.getCode());
            dos.writeInt(-5);
        }
        PacketFramer reader2 = new PacketFramer(
                new ByteArrayInputStream(negative.toByteArray()),
                new ByteArrayOutputStream()
        );
        assertThrows(ProtocolException.class, reader2::readFrame);
    }

    @Test
    void rejectsTruncatedPayloadWithEof() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(wire)) {
            dos.writeInt(ProtocolConstants.MAGIC_HEADER);
            dos.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            dos.writeByte(TcpFrameType.FILE_END.getCode());
            dos.writeInt(100);
            dos.write(new byte[20]); // truncated
        }

        PacketFramer reader = new PacketFramer(
                new ByteArrayInputStream(wire.toByteArray()),
                new ByteArrayOutputStream()
        );
        assertThrows(EOFException.class, reader::readFrame);
    }

    @Test
    void concurrentWritesRemainAtomicWithoutInterleaving() throws Exception {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        PacketFramer framer = new PacketFramer(new ByteArrayInputStream(new byte[0]), wire);

        int threads = 8;
        int framesPerThread = 25;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        for (int t = 0; t < threads; t++) {
            final int tid = t;
            futures.add(pool.submit(() -> {
                startGate.await();
                for (int i = 0; i < framesPerThread; i++) {
                    final int seq = i;
                    byte[] payload = ByteCodec.buildPayload(out -> {
                        out.writeInt(tid);
                        out.writeInt(seq);
                        ByteCodec.writeString(out, "msg-" + tid + "-" + seq);
                    });
                    framer.writeFrame(TcpFrameType.CLIPBOARD_SYNC, payload);
                }
                return null;
            }));
        }

        startGate.countDown();
        for (Future<?> f : futures) {
            f.get(10, TimeUnit.SECONDS);
        }
        pool.shutdown();

        PacketFramer reader = new PacketFramer(
                new ByteArrayInputStream(wire.toByteArray()),
                new ByteArrayOutputStream()
        );
        int count = 0;
        while (true) {
            try {
                PacketFrame frame = reader.readFrame();
                try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(frame.payload()))) {
                    int tid = dis.readInt();
                    int idx = dis.readInt();
                    String s = ByteCodec.readString(dis);
                    assertEquals("msg-" + tid + "-" + idx, s);
                }
                count++;
            } catch (EOFException eof) {
                break;
            }
        }
        assertEquals(threads * framesPerThread, count);
    }
}
