package com.lansync.protocol;

import java.net.InetAddress;
import java.util.Objects;

/**
 * Immutable snapshot of a discovered or manually added LAN peer.
 */
public record PeerInfo(
        String nodeUuid,
        String hostname,
        String osName,
        InetAddress address,
        int tcpPort,
        int udpPort,
        PresenceStatus status,
        long lastSeenNano,
        boolean manual,
        double rttMs,
        double packetLossPercent,
        String publicKeyBase64
) {

    public PeerInfo {
        Objects.requireNonNull(nodeUuid, "nodeUuid must not be null");
        Objects.requireNonNull(hostname, "hostname must not be null");
        Objects.requireNonNull(osName, "osName must not be null");
        Objects.requireNonNull(address, "address must not be null");
        Objects.requireNonNull(status, "status must not be null");
        publicKeyBase64 = publicKeyBase64 == null ? "" : publicKeyBase64;
        if (tcpPort < 1 || tcpPort > 65535) {
            throw new IllegalArgumentException("Invalid tcpPort: " + tcpPort);
        }
        if (udpPort < 0 || udpPort > 65535) {
            throw new IllegalArgumentException("Invalid udpPort: " + udpPort);
        }
    }

    public PeerInfo withHeartbeat(
            String hostname,
            String osName,
            InetAddress address,
            int tcpPort,
            int udpPort,
            PresenceStatus status,
            long lastSeenNano,
            String publicKeyBase64
    ) {
        String effectiveKey = (publicKeyBase64 == null || publicKeyBase64.isEmpty())
                ? this.publicKeyBase64
                : publicKeyBase64;
        return new PeerInfo(
                this.nodeUuid,
                hostname,
                osName,
                address,
                tcpPort,
                udpPort,
                status,
                lastSeenNano,
                this.manual,
                this.rttMs,
                this.packetLossPercent,
                effectiveKey
        );
    }

    public PeerInfo withLatency(double rttMs, double packetLossPercent) {
        return new PeerInfo(
                this.nodeUuid,
                this.hostname,
                this.osName,
                this.address,
                this.tcpPort,
                this.udpPort,
                this.status,
                this.lastSeenNano,
                this.manual,
                rttMs,
                packetLossPercent,
                this.publicKeyBase64
        );
    }

    public PeerInfo withStatus(PresenceStatus newStatus) {
        return new PeerInfo(
                this.nodeUuid,
                this.hostname,
                this.osName,
                this.address,
                this.tcpPort,
                this.udpPort,
                newStatus,
                this.lastSeenNano,
                this.manual,
                this.rttMs,
                this.packetLossPercent,
                this.publicKeyBase64
        );
    }

    public String endpointLabel() {
        return address.getHostAddress() + ":" + tcpPort;
    }

    public String shortUuid() {
        return nodeUuid.length() >= 8 ? nodeUuid.substring(0, 8) : nodeUuid;
    }
}
