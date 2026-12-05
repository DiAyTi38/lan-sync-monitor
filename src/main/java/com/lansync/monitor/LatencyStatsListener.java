package com.lansync.monitor;

import com.lansync.protocol.LatencyStats;

/**
 * Listener notified whenever a peer's RTT/Jitter/PacketLoss statistics update.
 */
@FunctionalInterface
public interface LatencyStatsListener {

    void onLatencyUpdated(LatencyStats stats);
}
