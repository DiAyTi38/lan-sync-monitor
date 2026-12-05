package com.lansync.discovery;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Objects;

/**
 * Represents a selectable IPv4 network interface for UDP Multicast/Broadcast discovery.
 */
public record NetworkInterfaceOption(
        String name,
        String displayName,
        InetAddress ipv4Address,
        InetAddress broadcastAddress,
        NetworkInterface networkInterface,
        boolean loopback
) {

    public NetworkInterfaceOption {
        Objects.requireNonNull(name, "name must not be null");
        Objects.requireNonNull(displayName, "displayName must not be null");
        Objects.requireNonNull(ipv4Address, "ipv4Address must not be null");
        Objects.requireNonNull(broadcastAddress, "broadcastAddress must not be null");
        Objects.requireNonNull(networkInterface, "networkInterface must not be null");
    }

    @Override
    public String toString() {
        String tag = loopback ? " [Loopback]" : "";
        return displayName + " (" + name + " - " + ipv4Address.getHostAddress() + ")" + tag;
    }
}
