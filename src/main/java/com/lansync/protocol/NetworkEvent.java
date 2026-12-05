package com.lansync.protocol;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable event emitted across modules to the Network Event Log and listeners.
 */
public record NetworkEvent(
        Instant timestamp,
        NetworkEventType type,
        String sourceModule,
        String peerId,
        String message
) {

    public NetworkEvent {
        Objects.requireNonNull(timestamp, "timestamp must not be null");
        Objects.requireNonNull(type, "type must not be null");
        Objects.requireNonNull(sourceModule, "sourceModule must not be null");
        Objects.requireNonNull(message, "message must not be null");
    }

    public static NetworkEvent now(NetworkEventType type, String sourceModule, String peerId, String message) {
        return new NetworkEvent(Instant.now(), type, sourceModule, peerId, message);
    }

    public static NetworkEvent now(NetworkEventType type, String sourceModule, String message) {
        return new NetworkEvent(Instant.now(), type, sourceModule, null, message);
    }
}
