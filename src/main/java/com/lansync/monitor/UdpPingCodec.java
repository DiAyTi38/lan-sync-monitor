package com.lansync.monitor;

import com.lansync.protocol.ByteCodec;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;
import com.lansync.protocol.UdpMessageType;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.Objects;

/**
 * Encodes and decodes UDP Unicast PING (0x10) and PONG (0x11) packets per LANP v1.
 * Wire header: [4B Magic][1B Version][1B Type][Payload].
 */
public final class UdpPingCodec {

    private static final int MAX_UUID_BYTES = 128;

    private UdpPingCodec() {
    }

    public sealed interface DecodedPingPacket permits PingPacket, PongPacket {
    }

    public record PingPacket(String senderUuid, long pingId, long t1Nano) implements DecodedPingPacket {
    }

    public record PongPacket(String responderUuid, long pingId, long t1Nano) implements DecodedPingPacket {
    }

    public static byte[] encodePing(String senderUuid, long pingId, long t1Nano) throws IOException {
        Objects.requireNonNull(senderUuid, "senderUuid must not be null");
        return ByteCodec.buildPayload(out -> {
            out.writeInt(ProtocolConstants.MAGIC_HEADER);
            out.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            out.writeByte(UdpMessageType.PING.getCode());
            ByteCodec.writeString(out, senderUuid, MAX_UUID_BYTES);
            out.writeLong(pingId);
            out.writeLong(t1Nano);
        });
    }

    public static byte[] encodePong(String responderUuid, long pingId, long t1Nano) throws IOException {
        Objects.requireNonNull(responderUuid, "responderUuid must not be null");
        return ByteCodec.buildPayload(out -> {
            out.writeInt(ProtocolConstants.MAGIC_HEADER);
            out.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            out.writeByte(UdpMessageType.PONG.getCode());
            ByteCodec.writeString(out, responderUuid, MAX_UUID_BYTES);
            out.writeLong(pingId);
            out.writeLong(t1Nano);
        });
    }

    public static DecodedPingPacket decode(byte[] datagram, int offset, int length) throws IOException {
        Objects.requireNonNull(datagram, "datagram must not be null");
        if (length < 6 || offset < 0 || offset + length > datagram.length) {
            throw new ProtocolException("Truncated UDP ping/pong packet: length=" + length);
        }

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(datagram, offset, length))) {
            int magic = in.readInt();
            if (magic != ProtocolConstants.MAGIC_HEADER) {
                throw new ProtocolException("Invalid UDP magic header: 0x" + String.format("%08X", magic));
            }
            byte version = in.readByte();
            if (version != ProtocolConstants.PROTOCOL_VERSION) {
                throw new ProtocolException("Unsupported UDP version: 0x" + String.format("%02X", version));
            }
            UdpMessageType type = UdpMessageType.fromCode(in.readByte());
            if (type != UdpMessageType.PING && type != UdpMessageType.PONG) {
                throw new ProtocolException("Unexpected discovery packet on ping socket: " + type);
            }
            String peerUuid = ByteCodec.readString(in, MAX_UUID_BYTES);
            long pingId = in.readLong();
            long t1Nano = in.readLong();

            return type == UdpMessageType.PING
                    ? new PingPacket(peerUuid, pingId, t1Nano)
                    : new PongPacket(peerUuid, pingId, t1Nano);
        }
    }
}
