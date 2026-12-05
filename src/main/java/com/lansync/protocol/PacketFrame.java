package com.lansync.protocol;

import java.util.Objects;

/**
 * Represents a single decoded TCP binary frame: [4B Magic][1B Type][4B Length][N Bytes Payload].
 */
public record PacketFrame(TcpFrameType type, byte[] payload) {

    public PacketFrame {
        Objects.requireNonNull(type, "type must not be null");
        Objects.requireNonNull(payload, "payload must not be null");
        if (payload.length > ProtocolConstants.MAX_FRAME_SIZE) {
            throw new IllegalArgumentException(
                    "Payload size " + payload.length + " exceeds MAX_FRAME_SIZE " + ProtocolConstants.MAX_FRAME_SIZE
            );
        }
    }
}
