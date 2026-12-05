package com.lansync.protocol;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ByteCodecTest {

    @Test
    void roundtripLargeUtf8Beyond64K() throws IOException {
        String unit = "Đồng bộ LAN tiếng Việt 🚀 ";
        String largeText = unit.repeat(4_000); // > 130 KB in UTF-8

        byte[] encoded = ByteCodec.buildPayload(out -> ByteCodec.writeString(out, largeText));
        try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(encoded))) {
            String decoded = ByteCodec.readString(dis);
            assertEquals(largeText, decoded);
        }
    }

    @Test
    void rejectsOversizedOrNegativeStringLength() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.writeInt(2_000_000);
        }

        try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
            assertThrows(ProtocolException.class, () -> ByteCodec.readString(dis, 1024));
        }

        ByteArrayOutputStream neg = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(neg)) {
            dos.writeInt(-1);
        }

        try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(neg.toByteArray()))) {
            assertThrows(ProtocolException.class, () -> ByteCodec.readString(dis));
        }
    }

    @Test
    void validatesPeerInfoAndPresenceStatus() throws Exception {
        assertEquals(PresenceStatus.DO_NOT_DISTURB, PresenceStatus.fromCode((byte) 0x02));
        assertThrows(ProtocolException.class, () -> PresenceStatus.fromCode((byte) 0x99));

        InetAddress localhost = InetAddress.getLoopbackAddress();
        assertThrows(IllegalArgumentException.class, () -> new PeerInfo(
                "uuid-1", "host", "macOS", localhost, 0, 9000,
                PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, ""
        ));
    }
}
