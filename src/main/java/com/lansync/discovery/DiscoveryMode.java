package com.lansync.discovery;

/**
 * Discovery transport mode supporting Multicast primary and Broadcast fallback
 * (for Wi-Fi networks that block IP multicast).
 */
public enum DiscoveryMode {
    MULTICAST("Multicast (239.10.20.30)"),
    BROADCAST_FALLBACK("UDP Broadcast Fallback"),
    HYBRID("Hybrid (Multicast + Broadcast)");

    private final String label;

    DiscoveryMode(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    @Override
    public String toString() {
        return label;
    }
}
