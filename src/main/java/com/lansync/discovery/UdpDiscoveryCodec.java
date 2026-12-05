package com.lansync.discovery;

import com.lansync.protocol.ByteCodec;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;
import com.lansync.protocol.UdpMessageType;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.Objects;

/**
 * Encodes and decodes signed UDP Discovery datagrams (BEACON and BYE) per LANP v1 spec.
 * Wire header: [4B Magic][1B Version][1B Type][Payload].
 */
public final class UdpDiscoveryCodec {

    private static final int MAX_UDP_FIELD_BYTES = 1024;

    private UdpDiscoveryCodec() {
    }

    public sealed interface DecodedPacket permits BeaconPacket, ByePacket {
    }

    public record BeaconPacket(
            String nodeUuid,
            String hostname,
            String osName,
            PresenceStatus status,
            int tcpListenPort,
            int udpUnicastPort,
            long timestampEpochMs,
            long nonce,
            byte[] publicKeyEncoded
    ) implements DecodedPacket {
    }

    public record ByePacket(
            String nodeUuid,
            long nonce,
            byte[] publicKeyEncoded
    ) implements DecodedPacket {
    }

    public static byte[] encodeBeacon(
            NodeIdentity identity,
            PresenceStatus status,
            int tcpListenPort,
            int udpUnicastPort
    ) throws IOException {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(status, "status must not be null");
        validatePort(tcpListenPort, "tcpListenPort");
        validatePort(udpUnicastPort, "udpUnicastPort");

        long timestampEpochMs = System.currentTimeMillis();
        long nonce = identity.nextNonce();
        byte[] publicKey = identity.publicKeyEncoded();

        byte[] canonical = buildBeaconCanonical(
                identity.nodeUuid(),
                identity.hostname(),
                identity.osName(),
                status,
                tcpListenPort,
                udpUnicastPort,
                timestampEpochMs,
                nonce,
                publicKey
        );
        byte[] signature = identity.sign(canonical);

        return ByteCodec.buildPayload(out -> {
            out.writeInt(ProtocolConstants.MAGIC_HEADER);
            out.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            out.writeByte(UdpMessageType.BEACON.getCode());
            ByteCodec.writeString(out, identity.nodeUuid(), MAX_UDP_FIELD_BYTES);
            ByteCodec.writeString(out, identity.hostname(), MAX_UDP_FIELD_BYTES);
            ByteCodec.writeString(out, identity.osName(), MAX_UDP_FIELD_BYTES);
            out.writeByte(status.getCode());
            out.writeInt(tcpListenPort);
            out.writeInt(udpUnicastPort);
            out.writeLong(timestampEpochMs);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            ByteCodec.writeBytes(out, signature, 0, signature.length, ProtocolConstants.ED25519_SIGNATURE_BYTES);
        });
    }

    public static byte[] encodeBye(NodeIdentity identity) throws IOException {
        Objects.requireNonNull(identity, "identity must not be null");
        long nonce = identity.nextNonce();
        byte[] publicKey = identity.publicKeyEncoded();

        byte[] canonical = buildByeCanonical(identity.nodeUuid(), nonce, publicKey);
        byte[] signature = identity.sign(canonical);

        return ByteCodec.buildPayload(out -> {
            out.writeInt(ProtocolConstants.MAGIC_HEADER);
            out.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            out.writeByte(UdpMessageType.BYE.getCode());
            ByteCodec.writeString(out, identity.nodeUuid(), MAX_UDP_FIELD_BYTES);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            ByteCodec.writeBytes(out, signature, 0, signature.length, ProtocolConstants.ED25519_SIGNATURE_BYTES);
        });
    }

    public static DecodedPacket decodeAndVerify(
            byte[] datagram,
            int offset,
            int length,
            IdentityVerifier verifier
    ) throws IOException {
        Objects.requireNonNull(datagram, "datagram must not be null");
        Objects.requireNonNull(verifier, "verifier must not be null");
        if (length < 6 || offset < 0 || offset + length > datagram.length) {
            throw new ProtocolException("UDP datagram truncated or invalid bounds: length=" + length);
        }

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(datagram, offset, length))) {
            int magic = in.readInt();
            if (magic != ProtocolConstants.MAGIC_HEADER) {
                throw new ProtocolException("Invalid UDP magic header: 0x" + String.format("%08X", magic));
            }
            byte version = in.readByte();
            if (version != ProtocolConstants.PROTOCOL_VERSION) {
                throw new ProtocolException("Unsupported UDP protocol version: 0x" + String.format("%02X", version));
            }
            UdpMessageType type = UdpMessageType.fromCode(in.readByte());
            return switch (type) {
                case BEACON -> decodeBeacon(in, verifier);
                case BYE -> decodeBye(in, verifier);
                case PING, PONG -> throw new ProtocolException("Unexpected ping/pong packet on discovery socket");
            };
        }
    }

    private static BeaconPacket decodeBeacon(DataInputStream in, IdentityVerifier verifier) throws IOException {
        String nodeUuid = ByteCodec.readString(in, MAX_UDP_FIELD_BYTES);
        String hostname = ByteCodec.readString(in, MAX_UDP_FIELD_BYTES);
        String osName = ByteCodec.readString(in, MAX_UDP_FIELD_BYTES);
        PresenceStatus status = PresenceStatus.fromCode(in.readByte());
        int tcpPort = in.readInt();
        int udpPort = in.readInt();
        validatePort(tcpPort, "tcpListenPort");
        validatePort(udpPort, "udpUnicastPort");
        long timestampEpochMs = in.readLong();
        long nonce = in.readLong();
        byte[] publicKey = ByteCodec.readBytes(in, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
        byte[] signature = ByteCodec.readBytes(in, ProtocolConstants.ED25519_SIGNATURE_BYTES);

        byte[] canonical = buildBeaconCanonical(
                nodeUuid, hostname, osName, status, tcpPort, udpPort, timestampEpochMs, nonce, publicKey
        );
        verifier.verifyAndRecordNonce(nodeUuid, publicKey, canonical, signature, nonce);

        return new BeaconPacket(
                nodeUuid, hostname, osName, status, tcpPort, udpPort, timestampEpochMs, nonce, publicKey
        );
    }

    private static ByePacket decodeBye(DataInputStream in, IdentityVerifier verifier) throws IOException {
        String nodeUuid = ByteCodec.readString(in, MAX_UDP_FIELD_BYTES);
        long nonce = in.readLong();
        byte[] publicKey = ByteCodec.readBytes(in, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
        byte[] signature = ByteCodec.readBytes(in, ProtocolConstants.ED25519_SIGNATURE_BYTES);

        byte[] canonical = buildByeCanonical(nodeUuid, nonce, publicKey);
        verifier.verifyAndRecordNonce(nodeUuid, publicKey, canonical, signature, nonce);

        return new ByePacket(nodeUuid, nonce, publicKey);
    }

    private static byte[] buildBeaconCanonical(
            String nodeUuid,
            String hostname,
            String osName,
            PresenceStatus status,
            int tcpListenPort,
            int udpUnicastPort,
            long timestampEpochMs,
            long nonce,
            byte[] publicKey
    ) throws IOException {
        return ByteCodec.buildPayload(out -> {
            out.writeByte(UdpMessageType.BEACON.getCode());
            ByteCodec.writeString(out, nodeUuid, MAX_UDP_FIELD_BYTES);
            ByteCodec.writeString(out, hostname, MAX_UDP_FIELD_BYTES);
            ByteCodec.writeString(out, osName, MAX_UDP_FIELD_BYTES);
            out.writeByte(status.getCode());
            out.writeInt(tcpListenPort);
            out.writeInt(udpUnicastPort);
            out.writeLong(timestampEpochMs);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
        });
    }

    private static byte[] buildByeCanonical(String nodeUuid, long nonce, byte[] publicKey) throws IOException {
        return ByteCodec.buildPayload(out -> {
            out.writeByte(UdpMessageType.BYE.getCode());
            ByteCodec.writeString(out, nodeUuid, MAX_UDP_FIELD_BYTES);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
        });
    }

    private static void validatePort(int port, String fieldName) throws ProtocolException {
        if (port < 1 || port > 65535) {
            throw new ProtocolException("Invalid " + fieldName + ": " + port);
        }
    }
}
