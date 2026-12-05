package com.lansync.protocol;

import java.util.List;
import java.util.Objects;

/**
 * Aggregated UDP Unicast PING/PONG latency statistics for a peer.
 */
public record LatencyStats(
        String peerUuid,
        double minRttMs,
        double avgRttMs,
        double lastRttMs,
        double jitterMs,
        double packetLossPercent,
        int sentCount,
        int receivedCount,
        List<Double> recentRttsMs
) {

    public LatencyStats {
        Objects.requireNonNull(peerUuid, "peerUuid must not be null");
        recentRttsMs = recentRttsMs == null ? List.of() : List.copyOf(recentRttsMs);
    }

    public static LatencyStats empty(String peerUuid) {
        return new LatencyStats(peerUuid, -1.0, -1.0, -1.0, 0.0, 0.0, 0, 0, List.of());
    }
}
