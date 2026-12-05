package com.lansync.monitor;

import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;
import com.lansync.protocol.UdpMessageType;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

class UdpPingCodecTest {

    @Test
    void roundtripPingAndPongPreservesPingIdAndT1Nano() throws Exception {
        long t1 = System.nanoTime();
        byte[] pingBytes = UdpPingCodec.encodePing("uuid-sender", 42L, t1);
        var ping = assertInstanceOf(
                UdpPingCodec.PingPacket.class,
                UdpPingCodec.decode(pingBytes, 0, pingBytes.length)
        );
        assertEquals("uuid-sender", ping.senderUuid());
        assertEquals(42L, ping.pingId());
        assertEquals(t1, ping.t1Nano());

        byte[] pongBytes = UdpPingCodec.encodePong("uuid-responder", ping.pingId(), ping.t1Nano());
        var pong = assertInstanceOf(
                UdpPingCodec.PongPacket.class,
                UdpPingCodec.decode(pongBytes, 0, pongBytes.length)
        );
        assertEquals("uuid-responder", pong.responderUuid());
        assertEquals(42L, pong.pingId());
        assertEquals(t1, pong.t1Nano());
    }

    @Test
    void rejectsWrongMagicVersionOrDiscoveryType() {
        byte[] badMagic = ByteBuffer.allocate(16)
                .putInt(0x11223344)
                .put(ProtocolConstants.PROTOCOL_VERSION)
                .put(UdpMessageType.PING.getCode())
                .array();
        assertThrows(ProtocolException.class, () -> UdpPingCodec.decode(badMagic, 0, badMagic.length));

        byte[] badVersion = ByteBuffer.allocate(16)
                .putInt(ProtocolConstants.MAGIC_HEADER)
                .put((byte) 0x05)
                .put(UdpMessageType.PING.getCode())
                .array();
        assertThrows(ProtocolException.class, () -> UdpPingCodec.decode(badVersion, 0, badVersion.length));

        byte[] discoveryType = ByteBuffer.allocate(16)
                .putInt(ProtocolConstants.MAGIC_HEADER)
                .put(ProtocolConstants.PROTOCOL_VERSION)
                .put(UdpMessageType.BEACON.getCode())
                .putInt(0)
                .array();
        assertThrows(ProtocolException.class, () -> UdpPingCodec.decode(discoveryType, 0, discoveryType.length));
    }
}
