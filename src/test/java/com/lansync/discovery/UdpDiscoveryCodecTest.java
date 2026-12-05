package com.lansync.discovery;

import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

class UdpDiscoveryCodecTest {

    @Test
    void roundtripSignedBeaconAndBye() throws Exception {
        NodeIdentity alice = NodeIdentity.generate("Alice-Mac", "macOS");
        IdentityVerifier verifier = new IdentityVerifier();

        byte[] beaconBytes = UdpDiscoveryCodec.encodeBeacon(alice, PresenceStatus.BUSY, 5001, 5002);
        var decodedBeacon = UdpDiscoveryCodec.decodeAndVerify(beaconBytes, 0, beaconBytes.length, verifier);
        var beacon = assertInstanceOf(UdpDiscoveryCodec.BeaconPacket.class, decodedBeacon);

        assertEquals(alice.nodeUuid(), beacon.nodeUuid());
        assertEquals("Alice-Mac", beacon.hostname());
        assertEquals("macOS", beacon.osName());
        assertEquals(PresenceStatus.BUSY, beacon.status());
        assertEquals(5001, beacon.tcpListenPort());
        assertEquals(5002, beacon.udpUnicastPort());

        byte[] byeBytes = UdpDiscoveryCodec.encodeBye(alice);
        var decodedBye = UdpDiscoveryCodec.decodeAndVerify(byeBytes, 0, byeBytes.length, verifier);
        var bye = assertInstanceOf(UdpDiscoveryCodec.ByePacket.class, decodedBye);
        assertEquals(alice.nodeUuid(), bye.nodeUuid());
    }

    @Test
    void rejectsInvalidMagicVersionTamperingAndReplay() throws Exception {
        NodeIdentity alice = NodeIdentity.generate("Alice-Mac", "macOS");
        IdentityVerifier verifier = new IdentityVerifier();

        byte[] beacon = UdpDiscoveryCodec.encodeBeacon(alice, PresenceStatus.AVAILABLE, 5001, 5002);

        // 1. Replay detection: decoding exact same packet twice must fail
        UdpDiscoveryCodec.decodeAndVerify(beacon, 0, beacon.length, verifier);
        assertThrows(ProtocolException.class, () ->
                UdpDiscoveryCodec.decodeAndVerify(beacon, 0, beacon.length, verifier));

        // 2. Wrong magic header
        byte[] badMagic = beacon.clone();
        badMagic[0] = 0x00;
        assertThrows(ProtocolException.class, () ->
                UdpDiscoveryCodec.decodeAndVerify(badMagic, 0, badMagic.length, verifier));

        // 3. Wrong protocol version
        byte[] badVersion = beacon.clone();
        badVersion[4] = 0x09;
        assertThrows(ProtocolException.class, () ->
                UdpDiscoveryCodec.decodeAndVerify(badVersion, 0, badVersion.length, verifier));

        // 4. Tamper tcpListenPort inside signed BEACON
        byte[] freshBeacon = UdpDiscoveryCodec.encodeBeacon(alice, PresenceStatus.AVAILABLE, 5001, 5002);
        // Flip a byte near the middle (hostname/port/timestamp region before signature)
        freshBeacon[freshBeacon.length - ProtocolConstants.ED25519_SIGNATURE_BYTES - 15] ^= 0x01;
        assertThrows(ProtocolException.class, () ->
                UdpDiscoveryCodec.decodeAndVerify(freshBeacon, 0, freshBeacon.length, verifier));
    }

    @Test
    void rejectsTruncatedUdpDatagram() {
        IdentityVerifier verifier = new IdentityVerifier();
        byte[] tiny = ByteBuffer.allocate(5).putInt(ProtocolConstants.MAGIC_HEADER).put((byte) 1).array();
        assertThrows(ProtocolException.class, () ->
                UdpDiscoveryCodec.decodeAndVerify(tiny, 0, tiny.length, verifier));
    }
}
